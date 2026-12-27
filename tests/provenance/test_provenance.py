"""The provenance gate: generate.py passes on the repository modulo expected_failures.json, and fails, naming the
setting, on each kind of drift it exists to catch."""
import csv
import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

import generate

ROOT = Path(__file__).resolve().parents[2]
PROVENANCE = Path(generate.PROVENANCE)
# The campaign render's format on a few rows, its values from Rhea's data-path intents (r650-campaign2).
RENDER_FIXTURE = ROOT / PROVENANCE / "fixture" / "render_values.csv"
# A justified gvisor deviation.
TSO = "Host NIC TSO/GSO (segmentation before AF_PACKET)"
# ix's T04: the persist timer re-armed in RTO_UNITS, as upstream 550bf28 (2899d266), unlike the import's 10 ms.
PERSIST = "persist backoff units"
# Caladan's iokerneld CPUs, named by iokcores (02d6bf07) where the import takes the lowest two allowed CPUs.
IOKCORES = "IOKernel control and dataplane CPUs (iokcores)"


class Copy:
    """A scratch repository holding exactly the files generate.py reads."""

    def __init__(self, files):
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name)
        for name in files:
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, self.root / name)

    def json(self, name, edit=None):
        path = self.root / name
        data = json.loads(path.read_text())
        if edit:
            edit(data)
            path.write_text(json.dumps(data))
        return data

    def failures(self, **kw):
        return generate.generate(self.root, **kw)[1]


class GateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows, cls.failures, cls.files, cls.notes = generate.generate(ROOT)

    def setUp(self):
        self.copy = Copy(self.files)
        self.addCleanup(self.copy.dir.cleanup)

    def spec(self, stack, edit):
        return self.copy.json(PROVENANCE / "spec" / f"{stack}.json", edit)

    def assertFails(self, failures, *needles):
        self.assertTrue(any(all(n in f for n in needles) for f in failures),
                        f"no failure names {needles}: {failures}")

    def test_repository_passes_modulo_expected_failures(self):
        self.assertEqual(self.failures, [])
        self.assertEqual(self.notes, [])
        self.assertEqual({r["stack"] for r in self.rows}, set(generate.STACKS))
        self.assertEqual(self.copy.failures(), [])

    def test_a_broken_regex_fails(self):
        self.spec("iip", lambda s: s["rows"][0]["our"].update(regex=r"^#define NUM_RX_DESC \((\d+)\) nothing$"))
        self.assertFails(self.copy.failures(), "iip/NIC RX descriptors per queue (NUM_RX_DESC)", "matches 0 times")

    def test_code_that_drifts_from_its_spec_fails(self):
        path = self.copy.root / "stacks/iip/main.c"
        path.write_text(path.read_text().replace("#define NUM_RX_DESC (1024)", "#define NUM_RX_DESC 1024"))
        self.assertFails(self.copy.failures(), "iip/NIC RX descriptors per queue (NUM_RX_DESC)", "matches 0 times")

    def test_a_setting_we_start_to_set_fails_its_absent_reader(self):
        path = self.copy.root / "stacks/gvisor/bridge/lifecycle.go"
        path.write_text(path.read_text() + "\n// TXChecksumOffload: true\n")
        self.assertFails(self.copy.failures(), "gvisor/fdbased TXChecksumOffload", "is set at")

    def test_a_corrupt_excerpt_fails(self):
        name = "seastar-import-8716518aa06ea266869a7fd7b3f4b495d22b5fdf/src/net/dpdk.cc"
        path = self.copy.root / generate.UPSTREAM / name
        path.write_text(path.read_text() + " ")
        failures = self.copy.failures()
        self.assertFails(failures, f"upstream {name}", "sha256")
        self.assertFails(failures, "seastar/Hardware flow control (--hw-fc)", "sha256")

    def test_an_unlisted_excerpt_fails(self):
        (self.copy.root / generate.UPSTREAM / "stray.c").write_text("int x;\n")
        self.assertFails(self.copy.failures(), "upstream stray.c", "not in manifest.json")

    def test_a_pin_that_moves_fails(self):
        self.spec("ntcp", lambda s: s["pins"][0].update(value="0" * 40))
        self.assertFails(self.copy.failures(), "ntcp pin", "pins fd13fde8")

    def test_a_justification_for_no_setting_fails(self):
        self.copy.json(PROVENANCE / "justifications.json",
                       lambda j: j["gvisor"].update({"no such setting": dict(text="because")}))
        self.assertFails(self.copy.failures(), "gvisor/no such setting", "justified, but no such setting")

    def test_a_justification_citing_a_line_number_fails(self):
        self.copy.json(PROVENANCE / "justifications.json", lambda j: j["gvisor"][TSO].update(
            text="see stacks/gvisor/bridge/lifecycle.go:101"))
        self.assertFails(self.copy.failures(), f"gvisor/{TSO}", "never by file:line")

    def test_a_cite_that_drifts_fails(self):
        self.copy.json(PROVENANCE / "justifications.json", lambda j: j["gvisor"][TSO]["cites"][0].update(
            regex="^// no such comment$"))
        self.assertFails(self.copy.failures(), f"gvisor/{TSO}", "cite", "matches 0 times")

    def test_a_differing_setting_without_justification_fails(self):
        setting = TSO
        self.assertTrue(any(r["setting"] == setting and r["differs"] is True for r in self.rows))
        self.copy.json(PROVENANCE / "justifications.json", lambda j: j["gvisor"].pop(setting))
        self.assertFails(self.copy.failures(), f"gvisor/{setting}", "differs from stock with no justification")

    def test_the_persist_row_without_its_justification_fails(self):
        row = next(r for r in self.rows if (r["stack"], r["setting"]) == ("ix", PERSIST))
        self.assertEqual((row["our_value"], row["stock_value"], row["differs"], row["chosen_or_inherited"],
                          row["upstream_note"]), ("RTO_UNITS", "10 * ONE_MS", True, "chosen", "upstream 550bf28: RTO_UNITS"))
        self.copy.json(PROVENANCE / "justifications.json", lambda j: j["ix"].pop(PERSIST))
        self.assertEqual(self.copy.failures(), [f"ix/{PERSIST}: differs from stock with no justification"])

    def test_the_persist_code_back_to_the_import_fails(self):
        # The timer handler's re-arm is the row's reader, tcp_receive's its justification's cite.
        for name, needles in (("stacks/ix/dp/net/tcp.c", ("matches 0 times in stacks/ix/dp/net/tcp.c",)),
                              ("stacks/ix/dp/net/tcp_in.c", ("cite", "matches 0 times in stacks/ix/dp/net/tcp_in.c"))):
            path = self.copy.root / name
            text = path.read_text()
            self.assertEqual(text.count("tcp_persist_backoff[pcb->persist_backoff - 1] * RTO_UNITS;"), 1)
            path.write_text(text.replace("tcp_persist_backoff[pcb->persist_backoff - 1] * RTO_UNITS;",
                                         "tcp_persist_backoff[pcb->persist_backoff - 1] * 10 * ONE_MS;"))
            self.assertFails(self.copy.failures(), f"ix/{PERSIST}", *needles)
            path.write_text(text)

    def test_the_caladan_tas_and_vpp_rows(self):
        by = {(r["stack"], r["setting"]): r for r in self.rows}

        def values(stack, setting):
            r = by[(stack, setting)]
            return r["our_value"], r["stock_value"], r["differs"], bool(r["justification"])

        self.assertEqual(values("caladan", "TCP receive window (TCP_DEFAULT_WIN)"), ("0x2000000", "0x1FFFF", True, True))
        self.assertEqual(values("tas", "flow state buffer length bits (rx_len/tx_len)"), ("28", "24", True, True))
        iok = by[("caladan", IOKCORES)]
        self.assertTrue(iok["our_value"].startswith("named by iokcores CTRL:DP"))
        self.assertEqual((iok["differs"], iok["chosen_or_inherited"], iok["stock_value"]),
                         (True, "chosen", "the lowest allowed CPU; its dataplane the next allowed CPU (noht) or its "
                                          "hyperthread"))
        self.assertTrue(iok["justification"])
        # The live tests pass none of these: each is the stack's default, as the import's.
        for stack, setting, value in (("caladan", "MTU (runtime.config host_mtu)", "1500"),
                                      ("tas", "MTU (tas-dp --mtu)", "1500"),
                                      ("tas", "flow receive buffer (--tcp-rxbuf-len)", "1024 * 1024"),
                                      ("vpp", "TCP MTU (startup.conf tcp { mtu })", "1500"),
                                      ("vpp", "buffers per NUMA node (buffers { buffers-per-numa })", "16384"),
                                      ("vpp", "VCL receive fifo (rx-fifo-size)", "1048576")):
            self.assertEqual(values(stack, setting), (value, value, False, False), setting)
            self.assertEqual(by[(stack, setting)]["chosen_or_inherited"], "inherited", setting)

    def test_the_caladan_and_tas_buffer_code_back_to_the_import_fails(self):
        for name, old, new, setting in (
                ("stacks/caladan/runtime/net/tcp.h", "0x2000000 /* 32 MiB, window scale 10 */", "0x1FFFF",
                 "caladan/TCP receive window (TCP_DEFAULT_WIN)"),
                ("stacks/tas/include/tas_memif.h", "#define FLEXNIC_PL_FLOWST_LEN_BITS 28",
                 "#define FLEXNIC_PL_FLOWST_LEN_BITS 24", "tas/flow state buffer length bits (rx_len/tx_len)")):
            path = self.copy.root / name
            text = path.read_text()
            self.assertEqual(text.count(old), 1)
            path.write_text(text.replace(old, new))
            self.assertFails(self.copy.failures(), setting)
            path.write_text(text)

    def test_buffers_set_without_their_condition_fail_their_absent_readers(self):
        # native.py sets these for a server that names its buffers alone; the lines, their condition gone or
        # another line that sets the same must fail.
        path = self.copy.root / "launch/stacks/native.py"
        text = path.read_text()
        rx, tx = "tas/flow receive buffer (--tcp-rxbuf-len)", "tas/flow transmit buffer (--tcp-txbuf-len)"
        numa = "vpp/buffers per NUMA node (buffers { buffers-per-numa })"
        fifos = ("vpp/VCL receive fifo (rx-fifo-size)", "vpp/VCL transmit fifo (tx-fifo-size)")
        for old, new, settings in (
                ('*([] if server.buffers is None else [f"--tcp-rxbuf-len=', '*([f"--tcp-rxbuf-len=', (rx, tx)),
                ('f"--tcp-txbuf-len={server.buffers}"]),', 'f"--tcp-txbuf-len=33554432"]),', (tx,)),
                ("        if server.buffers is not None:\n            rings =", "        if server.mtu:\n            rings =",
                 (numa, *fifos)),
                ('            fifos = (f"  rx-fifo-size', '        if workers:\n            fifos = (f"  rx-fifo-size', fifos),
                ("def server_status(native):", 'EXTRA = "--tcp-rxbuf-len=1 --tcp-txbuf-len=1 buffers-per-numa 1"\n\n\n'
                                               "def server_status(native):", (rx, tx, numa)),
                ("def server_status(native):", 'EXTRA = "rx-fifo-size 1 tx-fifo-size 1"\n\n\ndef server_status(native):', fifos)):
            self.assertEqual(text.count(old), 1, old)
            path.write_text(text.replace(old, new))
            failures = self.copy.failures()
            self.assertEqual(len(failures), len(settings), failures)
            for setting in settings:
                self.assertFails(failures, setting, "is set at")

    def test_iokcores_dropped_from_iokerneld_fails(self):
        path = self.copy.root / "stacks/caladan/iokernel/sched.c"
        text = path.read_text()
        self.assertEqual(text.count("\t\tsched_ctrl_core = cfg.ctrl_core;\n"), 1)
        path.write_text(text.replace("\t\tsched_ctrl_core = cfg.ctrl_core;\n", ""))
        self.assertFails(self.copy.failures(), f"caladan/{IOKCORES}", "matches 0 times")

    def test_the_harness_passing_a_caladan_mtu_fails_its_absent_reader(self):
        path = self.copy.root / "launch/stacks/native.py"
        text = path.read_text()
        self.assertEqual(text.count('"runtime_priority lc\\nlog_level 5\\n'), 1)
        path.write_text(text.replace('"runtime_priority lc\\nlog_level 5\\n', '"runtime_priority lc\\nhost_mtu 9000\\n'))
        self.assertFails(self.copy.failures(), "caladan/MTU (runtime.config host_mtu)", "is set at")

    def test_a_justification_on_a_setting_that_no_longer_differs_fails(self):
        # TCP_MAXRTX back to the import's 14.
        path = self.copy.root / "stacks/ix/inc/lwip/lwip/opt.h"
        text = path.read_text()
        self.assertEqual(text.count("#define TCP_MAXRTX                      12\n"), 1)
        path.write_text(text.replace("#define TCP_MAXRTX                      12\n", "#define TCP_MAXRTX                      14\n"))
        self.assertEqual(self.copy.failures(), ["ix/TCP_MAXRTX: stale justification: differs is false (computed)"])

    def test_a_justification_on_a_fact_fails(self):
        setting = "RX checksum verdict when NIC flag is neither GOOD nor BAD"
        self.assertTrue(any(r["setting"] == setting and r["differs"] == "fact" for r in self.rows))
        self.copy.json(PROVENANCE / "justifications.json", lambda j: j["iip"].update(
            {setting: dict(modes=["native"], text="a reason")}))
        self.assertEqual(self.copy.failures(), [f"iip/{setting}: stale justification: differs is \"fact\" (spec: a fact, "
                                                f"not a deviation: our vendored tree's checksum branch)"])

    def test_a_justification_without_its_modes_fails(self):
        self.copy.json(PROVENANCE / "justifications.json", lambda j: j["gvisor"][TSO].pop("modes"))
        self.assertEqual(self.copy.failures(), [f"gvisor/{TSO}: a justification's modes null is not a list of distinct "
                                                f"modes of ('native', 'render')"])
        for modes in ([], ["both"], ["native", "native"], "native"):
            self.copy.json(PROVENANCE / "justifications.json", lambda j: j["gvisor"][TSO].update(modes=modes))
            self.assertFails(self.copy.failures(), f"gvisor/{TSO}", f"modes {json.dumps(modes)} is not a list")

    def test_an_expected_failure_without_a_card_fails(self):
        self.copy.json(PROVENANCE / "expected_failures.json", lambda e: e[0].pop("card"))
        self.assertFails(self.copy.failures(), "expected failure names no card")

    def test_a_stale_expected_failure_fails(self):
        # One that no longer differs, one that now has a justification, one that names no setting.
        self.copy.json(PROVENANCE / "expected_failures.json", lambda e: e.extend([
            dict(stack="ntcp", setting="SACK", card="c1"), dict(stack="gvisor", setting="nothing", card="c1")]))
        self.copy.json(PROVENANCE / "justifications.json", lambda j: j["linux"].update(
            {"client VF offloads": dict(modes=["native"], text="a reason")}))
        failures = self.copy.failures()
        self.assertFails(failures, "ntcp/SACK", "stale expected failure (c1): no longer an unjustified deviation")
        self.assertFails(failures, "linux/client VF offloads", "stale expected failure (c349)")
        self.assertFails(failures, "gvisor/nothing", "stale expected failure (c1): no such setting")


class NtcpTsoTest(unittest.TestCase):
    """The TSO observation: each member's tcp_segmentation block, which must agree with tso.active."""

    def status(self, active, blocks):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "ntcp_status.json"
        path.write_text(json.dumps({"tso": {"requested": True, "active": active},
                                    "members": [{"tcp_segmentation": b} for b in blocks]}))
        return path

    def test_agreeing_members_read(self):
        block = {"max_aggregate_len": 65535, "max_segments": 64, "max_wire_bytes": 72717}
        value = json.loads(generate.ntcp_tso(self.status(True, [block, block])))
        self.assertEqual(value, {"tso.active": True, "members[].tcp_segmentation": [block, block]})
        self.assertFalse(json.loads(generate.ntcp_tso(self.status(False, [None])))["tso.active"])

    def test_a_member_that_disagrees_fails(self):
        with self.assertRaisesRegex(generate.SpecError, r"tso.active is true but members\[1\].tcp_segmentation is null"):
            generate.ntcp_tso(self.status(True, [{"max_segments": 64}, None]))
        with self.assertRaisesRegex(generate.SpecError, r"tso.active is false but members\[0\]"):
            generate.ntcp_tso(self.status(False, [{"max_segments": 64}]))


class RheaCase(unittest.TestCase):
    """A scratch repository with a Rhea data-path CSV of a few rows and a copy of the render fixture."""

    FIELDS = ("stack", "profile", "side", "setting", "value", "source", "channel", "category", "fact_field",
              "overrides_default", "fact_example", "notes")

    def setUp(self):
        self.copy = Copy(generate.generate(ROOT)[2])
        self.addCleanup(self.copy.dir.cleanup)
        self.csv = self.copy.root / "rhea.csv"
        self.render = self.copy.root / "render_values.csv"
        shutil.copyfile(RENDER_FIXTURE, self.render)
        self.rows = [
            # Every spec row's Rhea setting, with an intent its fact does not contradict.
            *[dict(stack=stack, profile="p", side=r["rhea"]["side"], setting=r["rhea"]["setting"], value="1",
                   channel="config", fact_field="log [startup]", fact_example="run: 1")
              for stack in generate.STACKS
              for r in json.loads((ROOT / PROVENANCE / "spec" / f"{stack}.json").read_text())["rows"] if "rhea" in r],
            dict(stack="ix", profile="p", side="server", setting="adaptive-tx", value="on", channel="tuner",
                 fact_field="nicstat coalesce['tx'] [window-start]", fact_example="run: False"),
            dict(stack="ix", profile="p", side="server", setting="net.core.default_qdisc", value="fq_codel",
                 channel="tuner", fact_field="facts.json runtime [pre-run]", fact_example="run: fq_codel"),
        ]
        # Only this CSV's intents are under test.
        expected = self.copy.root / PROVENANCE / "expected_failures.json"
        expected.write_text(json.dumps([e for e in json.loads(expected.read_text()) if e.get("kind") != "intent"]))

    def write(self):
        with open(self.csv, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=self.FIELDS, restval="")
            writer.writeheader()
            writer.writerows(self.rows)

    def expect(self, **entry):
        self.copy.json(PROVENANCE / "expected_failures.json", lambda e: e.append(dict(kind="intent", **entry)))

    def joined(self):
        return self.copy.failures(rhea=self.csv, render=self.render)


class RheaTest(RheaCase):
    """The join of Rhea's data-path CSV and its intent-not-applied check."""

    def test_an_intent_not_applied_fails_unless_expected_with_a_card(self):
        self.write()
        self.assertEqual(self.joined(),
                         ["ix/p/server/adaptive-tx: intent not applied (intent 'on', fact 'run: False')"])
        self.expect(stack="*", side="server", setting="adaptive-tx", card="c1")
        self.assertEqual(self.joined(), [])

    def test_a_stale_intent_entry_fails(self):
        self.rows[-2]["fact_example"] = "run: True"
        self.write()
        self.expect(stack="*", side="server", setting="adaptive-tx", card="c1")
        self.assertEqual(self.joined(),
                         ["*/adaptive-tx: stale expected intent failure (c1): Rhea's facts no longer contradict it"])

    def test_a_fact_outside_the_window_is_not_compared(self):
        self.rows[-2]["fact_field"] = "sysfs dump [post-run; R1/pilot dirs only]"
        self.write()
        self.assertEqual(self.joined(), [])

    def test_timing_tags(self):
        self.rows.append(dict(stack="gvisor", profile="p", side="server", setting="tcp-segmentation-offload", value="off",
                              channel="tuner", fact_field="facts.json runtime [pre-run]", fact_example="run: True"))
        self.write()
        rhea = generate.Rhea(self.csv, json.loads((ROOT / PROVENANCE / "rhea_app_set.json").read_text()))
        valid = {(r["stack"], r["setting"]): r["valid"] for r in rhea.rows}
        self.assertTrue(valid[("ix", "adaptive-tx")])  # window-start, the last bracket of the field
        self.assertTrue(valid[("ix", "net.core.default_qdisc")])  # pre-run, tuner-set: after the tuner
        self.assertFalse(valid[("gvisor", "tcp-segmentation-offload")])  # pre-run, but the agent sets it after start

    def test_a_mapped_setting_rhea_lacks_fails(self):
        self.rows = [r for r in self.rows if r["setting"] != "GOMAXPROCS"]
        self.write()
        self.assertTrue(any("gvisor/GOMAXPROCS" in f and "Rhea has no server row 'GOMAXPROCS'" in f
                            for f in self.joined()))


class RenderTest(RheaCase):
    """The campaign render as our value: the join on (profile, stack, role, key) and the deviation check on it."""

    def setUp(self):
        super().setUp()
        # Only the spec rows' Rhea settings, whose facts agree with their intents: not the two ix rows under test above.
        self.rows = [r for r in self.rows if (r["stack"], r["profile"]) != ("ix", "p") or r["channel"] == "config"]
        self.write()

    def edit_render(self, edit):
        with open(self.render, newline="") as f:
            rows = list(csv.DictReader(f))
        rows = edit(rows) or rows
        with open(self.render, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=generate.RENDER_COLUMNS)
            writer.writeheader()
            writer.writerows(rows)

    def set_value(self, stack, key, value, profile=None):
        def edit(rows):
            hit = [r for r in rows if r["stack"] == stack and r["key"] == key and profile in (None, r["profile"])]
            self.assertTrue(hit)
            for r in hit:
                r["value"] = value
        self.edit_render(edit)

    def test_the_render_is_our_value(self):
        rows, failures, _, notes = generate.generate(self.copy.root, rhea=self.csv, render=self.render)
        self.assertEqual((failures, notes), ([], []))
        by = {(r["stack"], r["setting"]): r for r in rows}
        buffer = by[("ix", "send_buffer -> TCP_SND_BUF")]
        self.assertEqual((buffer["our_value"], buffer["our_reader"], buffer["stock_value"], buffer["differs"],
                          buffer["expected_failure_card"]), ("262144", "render", "524288", True, "c363"))
        # native.py's value (524288) is read for drift but printed nowhere beside the render's.
        self.assertNotIn("524288", buffer["our_value"] + buffer["our_source"])
        self.assertIn("render masstree-R1 (plan fixture-masstree-R1-ix, rhea fixture)", buffer["our_source"])
        self.assertEqual(by[("mtcp", "max_concurrency")]["our_value"], "masstree-R1: 6144; spdk-4c-9k: 1536")
        # A key the render does not pass reads the stack's default.
        mtu = by[("seastar", "Port MTU (--mtu)")]
        self.assertEqual((mtu["our_value"], mtu["differs_basis"]),
                         ("masstree-R1: 1500; spdk-4c-9k: 9000", "computed from the render: spdk-4c-9k"))
        self.assertIn("masstree-R1 (plan fixture-masstree-R1-seastar, rhea fixture): not passed; default "
                      "stacks/seastar/include/seastar/net/net.hh:", mtu["our_source"])
        # The SPDK-12 render: MTU 9000 on caladan, tas and vpp, vpp's 65,536 buffers per NUMA node (c365), and
        # caladan's iokerneld on named CPUs (justified).
        for stack, setting, value in (("caladan", "MTU (runtime.config host_mtu)", "9000"),
                                      ("tas", "MTU (tas-dp --mtu)", "9000"),
                                      ("vpp", "TCP MTU (startup.conf tcp { mtu })", "9000"),
                                      ("vpp", "buffers per NUMA node (buffers { buffers-per-numa })", "65536")):
            row = by[(stack, setting)]
            self.assertEqual((row["our_value"], row["differs"], row["expected_failure_card"]), (value, True, "c365"))
        iok = by[("caladan", IOKCORES)]
        self.assertEqual((iok["our_value"], iok["differs"], iok["expected_failure_card"]), ("17:19", True, ""))
        self.assertTrue(iok["justification"])

    def test_a_justification_holds_only_in_its_modes(self):
        # --dpdk-pmd differs in both modes: native.py's on and the render's on, against stock's off.
        pmd = "seastar/DPDK PMD device (--dpdk-pmd)"
        unjustified = f"{pmd}: differs from stock with no justification"
        self.assertEqual((self.joined(), self.copy.failures()), ([], []))
        for modes, render, native in ((["native"], [unjustified], []), (["render"], [], [unjustified])):
            self.copy.json(PROVENANCE / "justifications.json", lambda j: j["seastar"]["DPDK PMD device (--dpdk-pmd)"].update(
                modes=modes))
            self.assertEqual((self.joined(), self.copy.failures()), (render, native), modes)
        # Its cites are checked in the mode it does not hold in too.
        self.copy.json(PROVENANCE / "justifications.json", lambda j: j["seastar"]["DPDK PMD device (--dpdk-pmd)"][
            "cites"][0].update(regex="^// no such comment$"))
        self.assertTrue(any(pmd in f and "cite" in f and "matches 0 times" in f for f in self.copy.failures()))

    def test_the_native_memory_justification_is_not_the_renders(self):
        # native.py's 1G is justified for the native profile; the render's value has no reason here (c540).
        memory = ("seastar", "Memory budget (--memory)")
        rows = {(r["stack"], r["setting"]): r for r in generate.generate(self.copy.root)[0]}
        self.assertEqual((rows[memory]["our_value"], bool(rows[memory]["justification"]),
                          rows[memory]["expected_failure_card"]), ("1G", True, ""))
        rows = {(r["stack"], r["setting"]): r for r in
                generate.generate(self.copy.root, rhea=self.csv, render=self.render)[0]}
        self.assertEqual((rows[memory]["our_reader"], rows[memory]["differs"], rows[memory]["justification"],
                          rows[memory]["expected_failure_card"]), ("render", True, "", "c540"))
        self.copy.json(PROVENANCE / "expected_failures.json", lambda e: e.remove(
            dict(stack=memory[0], setting=memory[1], card="c540", mode="render")))
        self.assertEqual(self.joined(), [f"{'/'.join(memory)}: differs from stock with no justification"])

    def test_a_render_without_iokcores_reads_our_iokerneld(self):
        self.set_value("caladan", "iokcores", "")
        rows, failures, _, _ = generate.generate(self.copy.root, rhea=self.csv, render=self.render)
        self.assertEqual(failures, [])
        iok = next(r for r in rows if (r["stack"], r["setting"]) == ("caladan", IOKCORES))
        self.assertTrue(iok["our_value"].startswith("named by iokcores CTRL:DP"))
        self.assertIn("not passed; default stacks/caladan/iokernel/sched.c:", iok["our_source"])

    def test_rhea_without_its_render_fails(self):
        self.render.unlink()
        with self.assertRaisesRegex(generate.SpecError, "render values .*render_values.csv are missing"):
            self.joined()
        with self.assertRaisesRegex(generate.SpecError, "--rhea and --render go together"):
            self.copy.failures(rhea=self.csv)
        with redirect_stderr(io.StringIO()) as err:
            code = generate.main(["--repo", str(self.copy.root), "--rhea", str(self.csv), "--render", str(self.render)])
        self.assertEqual(code, 1)
        self.assertIn("are missing", err.getvalue())

    def test_a_render_with_other_columns_fails(self):
        self.render.write_text("profile,stack,key,value\n")
        with self.assertRaisesRegex(generate.SpecError, "columns"):
            self.joined()

    def test_a_deviating_render_value_without_justification_fails(self):
        self.set_value("ix", "batch", "32", profile="spdk-4c-9k")
        self.assertEqual(self.joined(), ["ix/batch (RX frames per pass): differs from stock with no justification"])

    def test_a_render_key_the_spec_lacks_is_reported(self):
        self.edit_render(lambda rows: rows + [dict(profile="masstree-R1", stack="ix", role="server", key="no_such_key",
                                                   value="1", rhea_rev="fixture", plan_id="p")])
        rows, failures, _, notes = generate.generate(self.copy.root, rhea=self.csv, render=self.render)
        self.assertEqual(failures, [])
        self.assertEqual(notes, ["render key ix/server/no_such_key (masstree-R1) has no spec row"])

    def test_a_spec_key_the_render_lacks_fails(self):
        self.edit_render(lambda rows: [r for r in rows if (r["profile"], r["stack"], r["key"]) != (
            "spdk-4c-9k", "ix", "batch")])
        self.assertEqual(self.joined(), ["ix/batch (RX frames per pass): the render has no server 'batch' for ix in "
                                         "spdk-4c-9k"])

    def test_a_key_not_passed_without_a_default_fails(self):
        self.set_value("ix", "batch", "", profile="masstree-R1")
        self.assertEqual(self.joined(), ["ix/batch (RX frames per pass): the render passes no 'batch' in masstree-R1 "
                                         "and the spec names no default"])

    def test_a_key_listed_twice_fails(self):
        self.edit_render(lambda rows: rows + [r for r in rows if (r["stack"], r["key"]) == ("ix", "batch")][:1])
        with self.assertRaisesRegex(generate.SpecError, "masstree-R1/ix/server/batch listed twice"):
            self.joined()

    def test_expected_failures_hold_in_their_mode(self):
        # Rhea's corrected render (524288) leaves c363 stale; a native-mode entry is not judged on the render.
        self.set_value("ix", "send_buffer", "524288")
        self.assertEqual(self.joined(), ["ix/send_buffer -> TCP_SND_BUF: stale expected failure (c363): no longer an "
                                         "unjustified deviation"])
        self.set_value("ix", "send_buffer", "262144")
        # A native-only deviation: the harness's mtcp.conf at 2048 RX descriptors, where the render passes 1024.
        native = self.copy.root / "launch/stacks/native.py"
        text = native.read_text()
        self.assertEqual(text.count("\nrx_descriptor = 1024\n"), 1)
        native.write_text(text.replace("\nrx_descriptor = 1024\n", "\nrx_descriptor = 2048\n"))
        self.copy.json(PROVENANCE / "expected_failures.json", lambda e: e.append(
            dict(stack="mtcp", setting="NIC RX ring descriptors", card="c348", mode="native")))
        self.assertEqual(self.joined(), [])
        self.assertEqual(self.copy.failures(), [])
        self.copy.json(PROVENANCE / "expected_failures.json", lambda e: [
            x.pop("mode") for x in e if (x.get("stack"), x.get("setting")) == ("mtcp", "NIC RX ring descriptors")])
        self.assertEqual(self.joined(), ["mtcp/NIC RX ring descriptors: stale expected failure (c348): no longer an "
                                         "unjustified deviation"])
        self.assertEqual(self.copy.failures(), [])
        self.copy.json(PROVENANCE / "expected_failures.json", lambda e: e[0].update(mode="both"))
        self.assertFails = GateTest.assertFails.__get__(self)
        self.assertFails(self.copy.failures(), "expected failure mode 'both' is not one of")


if __name__ == "__main__":
    unittest.main()
