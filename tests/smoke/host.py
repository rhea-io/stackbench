"""The framework's smoke plugin (not a benchmark): a TCP echo server on kernel sockets.

    tests/run.py --benchmark smoke --backend linux --workers 1,2 --pf PF --out DIR
"""
from harness.plugin import Budget, HostPlugin, Variant
import stacks

PORT = 7007
CONNECTIONS = 32
BYTES = 8 << 20


class SmokePlugin(HostPlugin):
    name = "smoke"
    attribute = ("tests", "smoke")
    guest_roots = ("guest",)
    variants = (Variant("linux", "linux", ("tests", "smoke", "echo")),)
    ports = (PORT,)

    def budget(self, case):
        return Budget(ready=30, client=120, stop=15, refuse=30)

    def check_build(self, case, built, commands):
        echo = f"{built['variant']}/bin/stackbench-smoke-echo"
        commands.run([echo, "--help"], "smoke-echo-help", 30)

    def guest_config(self, case, built):
        return dict(connections=CONNECTIONS, bytes=BYTES, max_owners=max(stacks.supported_owners(case.stack)))


PLUGIN = SmokePlugin()
