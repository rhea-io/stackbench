"""ntcp in a cell: EAL and the owners live in the application; the shim binds each owner (ntcp.json's "cpus").

EAL runs --in-memory (stacks/ntcp/src/dpdk.rs eal_args): it makes no file under /dev/hugepages, and all it leaves
outside "dir" is its runtime directory. The status file, <dir>/ntcp-status.json (native.NTCP_STATUS), has a
writer thread, which the shim refuses to run on an owner's CPU: it binds itself to a CPU of its own, though the
process starts on the owners' alone. The application reports through evalsync only once every owner has returned
from listen(), so its readiness needs no look at the status file.

Its rings hold 1,024 frames each way, a frame of any MTU in one buffer (dpdk.rs mbuf_room()). An owner keeps up to 9,671
received frames there (3/4 of its rx_frame_budget), 13 MiB at MTU 1500 and 82 at 9000, and copies more. ntcp limits what
its connections hold to twice what all of ntcp.json's "max_connections" take with full buffers (lib.rs build()).

"retransmits" is this module as a program (COUNT), the live tests' own reader (native.snapshot()): each owner copies its
counts once, in its next drive, with no lock to wait for and no I/O (status.rs "Snapshots"). The status writer does the
rest on its own CPU, and the program runs there too.
"""
import json
import os
import sys
import uuid

from stacks import NICS, StackError, cpu_list, housekeeping_count, require
from stacks.native import (RX_MISSED_UNMEASURED, answered, check_eal_devices, eal_argv, port_snapshot, server_status,
                           snapshot, unserved)

from parts import EAL_RUNTIME, MODULES, Stack, dpdk_host, port_counter, port_losses, verbs_counter, written

# Its arguments: the status file, the CPUs it runs on, which it goes to before it loads anything, and where its modules
# are, this one and launch/stacks (one directory in the package).
COUNT = """import os, sys
os.sched_setaffinity(0, map(int, sys.argv[2].split(",")))
sys.path[:0] = sys.argv[3:]
import stack_ntcp
sys.exit(stack_ntcp.main(sys.argv[1]))"""
# ntcp's count of the segments an owner sent again, for whatever reason (Linux's RetransSegs).
RETRANSMITTED = "retransmitted_segments"


def owners(numbers):
    return "owner " + ", ".join(map(str, numbers))


def requested(path):
    server, token = dict(status=path), uuid.uuid4().hex
    status = server_status(server)
    require(status is not None, f"{path}: no such file: ntcp has not started")
    silent = unserved(status, ())
    require(not silent, f"{path}: {', '.join(silent)}, not running")
    status, waiting, seconds = snapshot(server, token)
    require(not waiting, f"{path}: {owners(waiting)} did not answer the counter snapshot in {seconds} s")
    return status, token


def rx_missed(path, cpu, pattern):
    os.sched_setaffinity(0, {int(cpu)})
    port = port_snapshot(*requested(path), path)
    return port_losses(port, "rx_missed", pattern, port.get(RX_MISSED_UNMEASURED))


def retransmitted(path):
    """The segments the owners of the server with the status file <path> have retransmitted since they started."""
    counters = answered(*requested(path))
    require(counters, f"{path}: names no owner")
    lacking = [owner for owner, found in counters.items() if type(found.get(RETRANSMITTED)) is not int]
    require(not lacking, f"{path}: {owners(lacking)} has no count {RETRANSMITTED}")
    return sum(found[RETRANSMITTED] for found in counters.values())


def main(path):
    try:
        print(retransmitted(path))
    except (StackError, OSError) as error:
        print(f"ntcp's retransmitted segments: {error}", file=sys.stderr)
        return 1
    return 0


class Ntcp(Stack):
    housekeeping = housekeeping_count("ntcp")

    def host(self, given, native):
        nic = given["nic"]
        # the live tests' guard: EAL may probe this one port, never the control NIC
        check_eal_devices(eal_argv(native.to_json()), nic["pci"], "ntcp's EAL arguments",
                          driver=nic["driver"], settings=given.get("tuning"), include_nic_devargs=True)
        housekeeping = json.loads(written(native, "ntcp.json"))["housekeeping_cpus"]
        return dpdk_host(given, [EAL_RUNTIME]) | dict(retransmits=[
            sys.executable, "-IBc", COUNT, native.status, cpu_list(housekeeping), *MODULES],
            ring_losses=port_counter(given, rx_missed, native.status, str(housekeeping[0]), verbs_counter(given)))


STACK = Ntcp()
