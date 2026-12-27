"""F-Stack in a cell: EAL and the one owner live in the application. Its library writes a log, f-stack-0.log, into the
working directory (stacks/fstack/lib/ff_log.c ff_log_open_set()). FreeBSD's counts of retransmitted segments are only
for a second process of F-Stack's own (tools/), which is not in the cell.

A connection's buffers are what SPDK asks for (app_spdk.py), up to fstack.ini's kern.ipc.maxsockbuf, the listener's
taken over by every connection it accepts. What was received stays in its packet buffer until the application reads it,
so SPDK's fstack.ini names one for each segment of 16 full windows of 32 MiB beside the port's (nb_mbuf, stacks.native
fstack_mbufs()): 393,216 at MTU 1500, 81,920 at 9000. The other applications have F-Stack's own 16,384
(lib/ff_dpdk_if.c init_mem_pool()). The rings hold 1,024 frames each way, a compile-time size (lib/ff_memory.h)."""
from parts import EalStack, written


class FStack(EalStack):
    writes_here = True

    def eal_argv(self, native):
        # each device of `allow` becomes an --allow=<device> of EAL's (lib/ff_config.c dpdk_args_setup())
        devices, = (line.partition("=")[2] for line in written(native, "fstack.ini").splitlines()
                    if line.startswith("allow="))
        return [word for device in devices.split(",") for word in ("-a", device)]


STACK = FStack()
