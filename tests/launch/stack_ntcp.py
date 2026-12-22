"""ntcp in a cell: EAL and the owners live in the application; the shim binds each owner (ntcp.json's "cpus").

EAL runs --in-memory (stacks/ntcp/src/dpdk.rs eal_args): it makes no file under /dev/hugepages, and all it leaves
outside "dir" is its runtime directory. The status file, <dir>/ntcp-status.json (native.NTCP_STATUS), has a
writer thread, which the shim refuses to run on an owner's CPU: it binds itself to a CPU of its own, though the
process starts on the owners' alone. The application reports through evalsync only once every owner has returned
from listen(), so its readiness needs no look at the status file.

Its rings hold 1,024 frames each way, a frame of any MTU in one buffer (dpdk.rs mbuf_room()). An owner's connections
share 256 MiB for what they hold, under pressure from 171 MiB on (lib.rs GroupMemory), which no configuration changes.
"""
from stacks import NICS
from stacks.native import check_eal_devices, eal_argv

from parts import EAL_RUNTIME, Stack, dpdk_host


class Ntcp(Stack):
    housekeeping = 1

    def host(self, given, native):
        nic = given["nic"]
        # the live tests' guard: EAL may probe this one port, never the control NIC
        check_eal_devices(eal_argv(native.to_json()), nic["pci"], "ntcp's EAL arguments", NICS[nic["driver"]]["devargs"])
        return dpdk_host(given, [EAL_RUNTIME])


STACK = Ntcp()
