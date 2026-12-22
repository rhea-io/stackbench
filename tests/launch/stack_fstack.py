"""F-Stack in a cell: EAL and the one owner live in the application. Its library writes a log, f-stack-0.log, into the
working directory (stacks/fstack/lib/ff_log.c ff_log_open_set()). FreeBSD's counts of retransmitted segments are only
for a second process of F-Stack's own (tools/), which is not in the cell."""
from parts import EalStack, written


class FStack(EalStack):
    writes_here = True

    def eal_argv(self, native):
        # each device of `allow` becomes an --allow=<device> of EAL's (lib/ff_config.c dpdk_args_setup())
        devices, = (line.partition("=")[2] for line in written(native, "fstack.ini").splitlines()
                    if line.startswith("allow="))
        return [word for device in devices.split(",") for word in ("-a", device)]


STACK = FStack()
