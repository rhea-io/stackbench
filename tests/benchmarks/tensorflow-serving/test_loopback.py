"""Whole TF Serving cases on loopback: the guest's real case phase (a fake guest kernel, real
processes) drives the installed guest module against the real stock and Linux socket-mux
binaries, with the real model, grpcurl and load client: the validation Predicts against the
SavedModel's ratings, both loads and the engine's statistics. Real traffic through the real
case logic, but over loopback, not over a VF. Also the validation requests against ML-100K
(benchmarks/tensorflow-serving/tests/selftest.py test_validation_requests).

The socket-mux server gets no TFS_ENGINE_CPU_BASE here: its owners would pin themselves to the
guest's owner CPUs 0.., which in the sandbox are the build host's, outside the CPUs the build was
given.

Runs in the plugin's sandbox test (tests.benchmarks.tensorflow-serving.selftest), which sets
TFS_VARIANT (.#benchmarks.tensorflow-serving.linux), TFS_STOCK (.stock), TFS_MODEL (.model),
TFS_CLIENT (.client), TFS_GUEST_ROOT (the plugin's guest root) and TFS_DATASET (ML-100K);
skipped elsewhere.
"""
import base64
from dataclasses import asdict
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
import zipfile

import selftest.support as support

ENV = {name: os.environ.get(f"TFS_{name.upper()}") for name in ("variant", "stock", "model", "client", "guest_root",
                                                                 "dataset")}
NEEDED = ("variant", "stock", "model", "client", "guest_root")


@unittest.skipUnless(all(ENV[n] for n in NEEDED), "needs TFS_VARIANT, TFS_STOCK, TFS_MODEL, TFS_CLIENT and "
                     "TFS_GUEST_ROOT (the plugin's sandbox test)")
class LoopbackTest(unittest.TestCase):
    def setUp(self):
        import case
        from harness import plugins
        from harness.plan import make_cases
        self.case_module = case
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.host = plugins.load("tensorflow-serving")
        self.cases = {c.name: c for c in make_cases(self.host, self.host.variants, [1, 2])}
        self.module = f"{ENV['guest_root']}/share/stackbench-plugin/guest.py"

    def run_case(self, name, variant):
        host_case = self.cases[name]
        out = self.tmp / name
        root = support.guest_root(out / "root")
        (out / "guest/logs").mkdir(parents=True)
        system = support.FakeGuest(root, out / "guest/logs", counters_step=10 ** 7)
        spec = support.case_spec(host_case.stack, host_case.owners or 1, variant=host_case.variant.name,
                                 ports=self.host.ports, config=self.host.guest_config(host_case, {}),
                                 budget=asdict(self.host.budget(host_case)),
                                 paths=dict(variant=variant, roots=dict(guest=ENV["guest_root"], model=ENV["model"],
                                                                        client=ENV["client"])))
        spec["case"].update(name=name, owners=host_case.owners)
        plugin = self.case_module.load_plugin(self.module)
        server, self.bases = plugin.server, []

        def unpinned(ctx):
            found = server(ctx)
            self.bases.append(found.env.pop("TFS_ENGINE_CPU_BASE", None))
            return found
        plugin.server = unpinned
        runner = self.case_module.CaseRunner(spec, system, plugin, out)
        return runner.run_case(1200), out

    def check_served(self, record, out):
        self.assertTrue(record["passed"], json.dumps(record, indent=2)[-4000:])
        tfs = json.loads((out / "case/tfs.json").read_text())
        self.assertEqual([p["name"] for p in tfs["predict"]], ["observed-pairs", "one-user"])
        self.assertTrue(all(p["max_difference"] <= 1e-4 for p in tfs["predict"]), tfs["predict"])
        for name, load in record["fields"]["loads"].items():
            summary = json.loads((out / f"case/load/{name}.json").read_text())
            self.assertEqual(summary["errors"], 0)
            self.assertGreaterEqual(summary["count"], load["requests"])
        self.assertGreaterEqual(record["server_kernel_inet_sockets"], 1)
        return tfs

    def test_linux_cases_serve_the_model_and_count_their_owners(self):
        for name, owners in (("linux-1", 1), ("linux-2", 2)):
            with self.subTest(case=name):
                record, out = self.run_case(name, ENV["variant"])
                tfs = self.check_served(record, out)
                self.assertEqual(self.bases, ["0"])
                stats = json.loads((out / "case/stats.json").read_text())
                self.assertEqual((stats["backend"], len(stats["owners"])), ("linux", owners))
                self.assertGreaterEqual(tfs["stats_totals"]["accepted"], 18)
                # the owner core ended the owners and the backend
                self.assertEqual((tfs["stop"]["signal"], tfs["stop"]["exit_status"]), ("SIGTERM", 0))
                self.assertIn("tfs-owner: SIGTERM: owners and backend ended", tfs["stop"]["output"])

    def test_stock_serves_the_model(self):
        record, out = self.run_case("stock", ENV["stock"])
        tfs = self.check_served(record, out)
        self.assertEqual(self.bases, [None])
        self.assertFalse((out / "case/stats.json").exists())
        # TF Serving dies of SIGTERM: recorded, not judged
        self.assertEqual((tfs["stop"]["signal"], tfs["stop"]["exit_status"]), ("SIGTERM", -15))

    @unittest.skipUnless(ENV["dataset"], "needs TFS_DATASET")
    def test_validation_requests(self):
        validation = json.loads((Path(ENV["guest_root"]) / "share/stackbench-plugin/validation.json").read_text())
        with zipfile.ZipFile(ENV["dataset"]) as zf:
            items = zf.read("ml-100k/u.item").decode("latin-1").splitlines()
            data = zf.read("ml-100k/u.data").decode("ascii").splitlines()
        title = {line.split("|")[0]: line.split("|")[1] for line in items if line}
        observed = {(f[0], title[f[1]]) for f in (line.split("\t") for line in data if line)}

        def values(request, name):
            return [base64.b64decode(v).decode() for v in request["inputs"][name]["string_val"]]

        pairs, user = validation["requests"]
        self.assertEqual([pairs["name"], user["name"]], ["observed-pairs", "one-user"])
        p = list(zip(values(pairs["request"], "user_id"), values(pairs["request"], "movie_title")))
        self.assertGreaterEqual(len(set(p)), 24)
        self.assertGreaterEqual(len({u for u, _ in p}), 2)
        self.assertTrue(set(p) <= observed)
        users, movies = values(user["request"], "user_id"), values(user["request"], "movie_title")
        self.assertEqual(len(set(users)), 1)
        self.assertGreaterEqual(len(set(movies)), 10)
        self.assertTrue(set(movies) <= set(title.values()))
        for item in validation["requests"]:
            self.assertEqual(len(item["expected"]), len(values(item["request"], "user_id")))
            self.assertEqual(item["request"]["model_spec"]["name"], "ranking")


if __name__ == "__main__":
    unittest.main()
