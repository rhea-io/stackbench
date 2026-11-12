"""ntcp-lab's host side: its one variant and one-case plan, its roots, budgets and guest
configuration, the guest root's modules (every helper guest.py imports is installed next to
it) and the build checks over a fake dpdk_echo."""
import ast
import json
from pathlib import Path
import re
import shutil
import tempfile
import time
import unittest

import selftest.support  # noqa: F401  (paths)

from harness import plan as planning, plugins
from harness.process import Commands

import ntcp_lab_runs as runs  # next to this file

HERE = Path(__file__).resolve().parent
PLUGIN = plugins.load("ntcp-lab")
HOST = type(PLUGIN).budget.__globals__
CASES = {c.name: c for c in planning.make_cases(PLUGIN, PLUGIN.variants, [1, 2, 4], flamegraphs=True)}

# dpdk_echo's USAGE at ntcp 493a077, its first line
USAGE = ("usage: dpdk_echo --dev DEVARGS [--eal ARG]... --ip A.B.C.D [--ip ...] --prefix LEN "
         "[--gateway A.B.C.D] [--neighbor A.B.C.D=MAC]... --server IP:PORT [--connections N] "
         "[--duration SECS] [--request-size OCTETS] [--isolate] [--rx-timestamps] [--cpu N]... "
         "[--members N [--steering auto|rules|rss|none]] [--secret-from-urandom]")


class PlanTest(unittest.TestCase):
    def test_one_variant_one_case_whatever_the_owner_counts(self):
        self.assertEqual(PLUGIN.variants, (plugins.Variant("ntcp", "ntcp", ("stacks", "ntcp", "dpdkEcho"), per_owner=False),))
        self.assertEqual([(c.name, c.stack, c.owners, c.kind, c.native_owners, c.flamegraphs)
                          for c in CASES.values()],
                         [("ntcp", "ntcp", None, "serve", 1, False)])
        self.assertEqual((PLUGIN.attribute, PLUGIN.guest_roots, PLUGIN.ports, PLUGIN.requirements),
                         (("tests", "benchmarks", "ntcp-lab"), ("guest",), (7070,), ()))

    def test_roots(self):
        requests, per_case = planning.root_requests(PLUGIN, list(CASES.values()), "6_12")
        self.assertEqual(requests["variant.ntcp"], (("stacks", "ntcp", "dpdkEcho"),
                                                    (("backendLibs", ("backendLibs",)),
                                                     ("custom_dpdk", ("custom_dpdk",)))))
        self.assertEqual(requests["plugin.guest"], (("tests", "benchmarks", "ntcp-lab", "guest"), ()))
        for case in CASES.values():
            self.assertEqual(per_case[case.name], ["guest.system", "guest.agent", "plugin.guest", "variant.ntcp"])

    def test_budgets_and_guest_config(self):
        serve = PLUGIN.budget(CASES["ntcp"])
        config = PLUGIN.guest_config(CASES["ntcp"], {})
        seconds = config["seconds"]
        # the client phase covers every run, its kill and the peer's snapshots around it, each of
        # two bounded commands
        self.assertGreaterEqual(serve.client,
                                HOST["RUNS"] * (seconds["run"] + seconds["kill"] + 2 * seconds["snapshot"]))
        self.assertGreater(seconds["snapshot"], 3 * seconds["command"])
        self.assertGreater(seconds["run"], config["duration"] + 30)
        self.assertEqual((HOST["RUNS"], serve.client), (19, 3830))
        self.assertEqual(seconds["matrix"], serve.client)
        self.assertEqual((config["duration"], config["connections"]), (10, 16))
        for case in CASES.values():
            planning.timeouts(case, PLUGIN.budget(case), 300)
        json.dumps(config)
        self.assertEqual(len(runs.specs()), HOST["RUNS"])


class GuestRootTest(unittest.TestCase):
    """default.nix installs guest.py and every helper module it (or a helper) imports next to it."""

    def test_helpers_are_installed_next_to_the_guest_module(self):
        nix = (HERE / "default.nix").read_text()
        installed = set(re.findall(r"install -Dm444 \$\{\./([a-z_]+)\.py\} \$d/\1\.py", nix))
        local = {p.stem for p in HERE.glob("*.py") if not p.stem.startswith("test_")} - {"host"}
        seen, todo = set(), ["guest"]
        while todo:
            module = todo.pop()
            seen.add(module)
            tree = ast.parse((HERE / f"{module}.py").read_text())
            for node in ast.walk(tree):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                    [node.module] if isinstance(node, ast.ImportFrom) and node.module else []
                todo += [n for n in names if n in local and n not in seen]
        self.assertEqual(seen, local)
        self.assertEqual(installed, local)
        self.assertEqual(set(HOST["GUEST_MODULES"]), local)
        self.assertTrue(all(p.startswith("ntcp_lab_") for p in local - {"guest"}))
        self.assertIn("bin/ntcp-lab-python", nix)
        self.assertIn("${pkgs.tcpdump}/bin/tcpdump $out/bin/ntcp-lab-tcpdump", nix)


class BuildTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.commands = Commands(self.tmp / "logs", time.monotonic() + 300)

    def built(self, usage=USAGE, executable=True, passthru=("backendLibs", "custom_dpdk"), python=True,
              tcpdump=True):
        build = self.tmp / f"build-{len(list(self.tmp.glob('build-*')))}"
        variant, root = build / "variant", build / "root"
        (variant / "bin").mkdir(parents=True)
        program = variant / "bin/dpdk_echo"
        program.write_text(f"#!/bin/sh\necho 'dpdk_echo: {usage}' >&2\nexit 1\n")
        program.chmod(0o755 if executable else 0o644)
        (root / "bin").mkdir(parents=True)
        for program, wanted in (("ntcp-lab-python", python), ("ntcp-lab-tcpdump", tcpdump)):
            if wanted:
                (root / "bin" / program).write_text("#!/bin/sh\n")
                (root / "bin" / program).chmod(0o755)
        paths = {}
        for name in passthru:
            paths[name] = str(build / name)
            Path(paths[name]).mkdir()
        return dict(variant=str(variant), passthru=paths, roots=dict(guest=str(root)))

    def check(self, built):
        plugin = type(PLUGIN)()
        plugin.check_build(CASES["ntcp"], built, self.commands)
        return plugin

    def test_a_good_build(self):
        built = self.built()
        plugin = self.check(built)
        record = plugin.guest_config(CASES["ntcp"], built)["build"]
        self.assertEqual(record["executable"], built["variant"] + "/bin/dpdk_echo")
        self.assertEqual(record["custom_dpdk"], built["passthru"]["custom_dpdk"])

    def test_bad_builds_are_refused(self):
        for built, message in (
                (self.built(executable=False), "is not an executable"),
                (self.built(usage=USAGE.replace(" [--isolate]", "")), r"lists no \['--isolate'\]"),
                (self.built(usage=USAGE.replace(" [--request-size OCTETS]", "")), r"lists no \['--request-size'\]"),
                (self.built(usage=USAGE.replace("auto|rules|rss|none", "auto|rss")), "auto|rules|rss|none"),
                (self.built(usage=USAGE.replace("--members N ", "--members-of N ")), "--members"),
                (self.built(passthru=("backendLibs",)), "the variant has no custom_dpdk"),
                (self.built(python=False), "lacks bin/ntcp-lab-python"),
                (self.built(tcpdump=False), "lacks bin/ntcp-lab-tcpdump")):
            with self.subTest(message=message), self.assertRaisesRegex(HOST["BuildError"], message):
                self.check(built)


if __name__ == "__main__":
    unittest.main()
