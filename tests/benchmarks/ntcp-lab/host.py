"""ntcp-lab's host side: ntcp's dpdk_echo (.#stacks.ntcp.dpdkEcho, the one
variant, on the ntcp stack) on the server VF against a kernel TCP echo peer in
the client namespace: a functional check of ntcp's shared-address mode (what the
VF's mlx5 PMD accepts and reports, whether shared flows work in every
steering mode, and whether 64 KiB requests leave as TSO aggregates the peer
takes intact, with PSH and FIN on each aggregate's last segment only, as the
peer's capture shows, and on mlx5 16 KiB and 2000-octet requests as one
aggregate each, the pushed short tail its last segment), not a measurement.

    tests/run.py --benchmark ntcp-lab --all --pf PF --out DIR

One dpdk_echo process drives the whole VF and picks its own member counts: the
variant has no owner counts (one case, "ntcp", whatever --workers asks). The
guest side gets every bound through guest_config(). Flamegraphs are off.
"""
import os
from pathlib import Path
import re

from harness.plugin import Budget, HostPlugin, Variant
import stacks

PORT = 7070
EXECUTABLE = "bin/dpdk_echo"
# In the guest root (default.nix): the interpreter of the driver and the echo peer.
PYTHON = "bin/ntcp-lab-python"
# In the guest root: the peer's capture of the TSO runs.
TCPDUMP = "bin/ntcp-lab-tcpdump"
GUEST_MODULES = ("guest", "ntcp_lab_capture", "ntcp_lab_driver", "ntcp_lab_echo", "ntcp_lab_runs",
                 "ntcp_lab_verdicts")
# What dpdk_echo --help must list: every option the matrix uses.
OPTIONS = ("--dev", "--eal", "--ip", "--prefix", "--neighbor", "--server", "--connections", "--duration",
           "--request-size", "--isolate", "--cpu", "--members", "--steering", "auto|rules|rss|none")

DURATION = 10               # dpdk_echo --duration of every run
CONNECTIONS = 16            # the connections every run opens in total (ntcp_lab_runs.matrix)
RUNS = 21                   # ntcp_lab_runs.specs(): 13 of 16-octet requests, 6 of 64 KiB, 16 KiB and 2000
RUN_SECONDS = 90            # one run: EAL's start-up, the duration, drain and linger
KILL_SECONDS = 10           # a run killed after RUN_SECONDS
COMMAND_SECONDS = 15        # one ip, nstat or ethtool command; the echo peer's exit
# The peer's snapshot (nstat, ethtool -S), before and after each run, and around a TSO run the start
# or the stop of its capture.
SNAPSHOT_SECONDS = 3 * COMMAND_SECONDS + 5
PEER_SECONDS = 15           # the echo peer listening
HELP_SECONDS = 30
READY_SECONDS = 30          # the driver's marker
STOP_SECONDS = 30


def matrix_seconds():
    return RUNS * (RUN_SECONDS + KILL_SECONDS + 2 * SNAPSHOT_SECONDS) + 30


class BuildError(ValueError):
    pass


def require(value, message):
    if not value:
        raise BuildError(message)


class NtcpLabPlugin(HostPlugin):
    name = "ntcp-lab"
    attribute = ("tests", "benchmarks", "ntcp-lab")
    guest_roots = ("guest",)
    variants = (Variant("ntcp", "ntcp", ("stacks", "ntcp", "dpdkEcho"), per_owner=False),)
    ports = (PORT,)

    def __init__(self):
        self.verified = {}

    def flamegraph(self, case):
        return False

    def budget(self, case):
        return Budget(ready=READY_SECONDS, client=matrix_seconds(), stop=STOP_SECONDS + COMMAND_SECONDS,
                      refuse=0, prepare=PEER_SECONDS + 5 * COMMAND_SECONDS, verdict=30)

    def check_build(self, case, built, commands):
        """bin/dpdk_echo is an executable whose --help lists OPTIONS, the case carries the
        variant's backendLibs and custom_dpdk, and the guest root its interpreter and tcpdump."""
        if built["variant"] in self.verified:
            return
        executable = Path(built["variant"]) / EXECUTABLE
        require(executable.is_file() and os.access(executable, os.X_OK),
                f"{case.name}: {executable} is not an executable")
        # dpdk_echo prints its usage for --help and exits 1, before EAL starts
        _, text = commands.run([str(executable), "--help"], "dpdk-echo-help", HELP_SECONDS, check=False)
        missing = [o for o in OPTIONS if not re.search(rf"(?<![\w-]){re.escape(o)}(?![\w-])", text)]
        require(not missing, f"{case.name}: dpdk_echo --help lists no {missing}: {text[-1000:]}")
        passthru = built.get("passthru", {})
        for key in stacks.guest_roots(case.stack):
            require(passthru.get(key) and Path(passthru[key]).is_dir(), f"{case.name}: the variant has no {key}")
        root = Path(built["roots"]["guest"])
        for program in (PYTHON, TCPDUMP):
            require(os.access(root / program, os.X_OK), f"{case.name}: the guest root lacks {program}")
        self.verified[built["variant"]] = dict(executable=str(executable),
                                               **{key: passthru[key] for key in stacks.guest_roots(case.stack)})

    def guest_config(self, case, built):
        return dict(duration=DURATION, connections=CONNECTIONS,
                    seconds=dict(run=RUN_SECONDS, kill=KILL_SECONDS, command=COMMAND_SECONDS, peer=PEER_SECONDS,
                                 capture=COMMAND_SECONDS, snapshot=SNAPSHOT_SECONDS, matrix=matrix_seconds()),
                    build=self.verified.get(built.get("variant")) if built else None)


PLUGIN = NtcpLabPlugin()
