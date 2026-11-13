"""The smoke plugin's own tests: the echo server, probe and client on loopback, and the host plugin."""
import json
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

HERE = Path(__file__).resolve().parent
ECHO = HERE / "echo.py"


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class EchoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.port = free_port()

    def echo(self, *argv, **kwargs):
        return subprocess.run([sys.executable, "-B", str(ECHO), *argv, "--address", "127.0.0.1", "--port",
                               str(self.port)], capture_output=True, text=True, timeout=60, **kwargs)

    def start(self, owners, max_owners=2):
        server = subprocess.Popen([sys.executable, "-B", str(ECHO), "serve", "--address", "127.0.0.1", "--port",
                                   str(self.port), "--owners", str(owners), "--max-owners", str(max_owners),
                                   "--stats", str(self.tmp / "stats.json")], stdout=subprocess.PIPE, text=True)
        self.addCleanup(lambda: server.poll() is None and server.kill())
        self.assertIn(f"{owners} owners ready", server.stdout.readline())
        return server

    def test_two_owners_echo_every_byte(self):
        self.assertEqual(self.echo("probe").returncode, 1)
        server = self.start(2)
        self.assertEqual(self.echo("probe").returncode, 0)
        result = self.echo("client", "--connections", "32", "--bytes", str(1 << 18), "--out", str(self.tmp / "c.json"))
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads((self.tmp / "c.json").read_text())
        self.assertTrue(report["passed"])
        self.assertEqual(report["received"], 32 << 18)
        server.send_signal(signal.SIGTERM)
        self.assertEqual(server.wait(30), 0)
        stats = json.loads((self.tmp / "stats.json").read_text())["owners"]
        self.assertEqual(len(stats), 2)
        self.assertEqual(sum(o["bytes"] for o in stats), 32 << 18)
        self.assertEqual(sum(o["accepted"] for o in stats), 33)

    def test_more_owners_than_supported_are_refused_before_listening(self):
        started = time.monotonic()
        result = subprocess.run([sys.executable, "-B", str(ECHO), "serve", "--address", "127.0.0.1", "--port",
                                 str(self.port), "--owners", "2", "--max-owners", "1", "--stats", str(self.tmp / "s")],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 2)
        self.assertIn("refusing 2 owners: the stack supports at most 1", result.stdout)
        self.assertLess(time.monotonic() - started, 20)
        self.assertEqual(self.echo("probe").returncode, 1)

    def test_a_client_without_server_fails(self):
        result = self.echo("client", "--connections", "2", "--bytes", "1024", "--out", str(self.tmp / "c.json"))
        self.assertEqual(result.returncode, 1)
        self.assertFalse(json.loads((self.tmp / "c.json").read_text())["passed"])


class HostPluginTest(unittest.TestCase):
    def test_variants_budget_and_config(self):
        import selftest.support  # noqa: F401  (paths)
        from harness import plugins
        from harness.plan import make_cases
        smoke = plugins.load("smoke")
        cases = make_cases(smoke, smoke.variants, [1, 2, 4], everything=True)
        self.assertEqual([(c.name, c.kind) for c in cases],
                         [("linux-1", "serve"), ("linux-2", "serve"), ("linux-4", "serve")])
        self.assertEqual(smoke.guest_config(cases[1], {})["max_owners"], 4)
        self.assertGreater(smoke.budget(cases[0]).seconds("serve"), 0)


if __name__ == "__main__":
    unittest.main()
