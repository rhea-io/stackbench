"""F-Stack in a cell: EAL and the one owner live in the application. Its library writes a log, f-stack-0.log, into the
working directory (stacks/fstack/lib/ff_log.c ff_log_open_set()). FreeBSD's counts of retransmitted segments are only
for a second process of F-Stack's own (tools/), which is not in the cell.

A connection's buffers are what SPDK asks for (app_spdk.py), up to fstack.ini's kern.ipc.maxsockbuf, the listener's
taken over by every connection it accepts. What was received stays in its packet buffer until the application reads it,
and there are 16,384 of those for all connections and the port's rings, a frame each (lib/ff_dpdk_if.c init_mem_pool()):
22 MiB at MTU 1500, less than one connection's full window of 32 MiB, and 140 MiB at 9000, beyond which frames are lost.
SPDK's 16 connections have at most 8 MiB in flight with 4 requests of 128 KiB each, were they all writes, and 254 with
the 127 each that a fixed rate may reach. The rings hold 512 frames each way, a compile-time size (lib/ff_memory.h)."""
from parts import EalStack, written


class FStack(EalStack):
    writes_here = True

    def eal_argv(self, native):
        # each device of `allow` becomes an --allow=<device> of EAL's (lib/ff_config.c dpdk_args_setup())
        devices, = (line.partition("=")[2] for line in written(native, "fstack.ini").splitlines()
                    if line.startswith("allow="))
        return [word for device in devices.split(",") for word in ("-a", device)]


STACK = FStack()
