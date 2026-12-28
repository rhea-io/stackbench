"""F-Stack in a cell: one owner and EAL in the application. SPDK raises only the socket limits;
all applications use the native packet pool. The library writes a primary record outside EAL's directory.

The small applications have 64 KiB each way, fixed: the SYN-ACK offers the peer 65,535 bytes, later segments up to
65,536. The mbufs of either buffer may take 72 KiB (maxsockbuf), which answers written in small pieces reach first.

The version with our repairs asks about a closed window after one resend timeout instead of 5 s (FSTACK_PERSMIN)."""
from parts import EalStack, written


class FStack(EalStack):
    leftovers = ("/var/run/ff_primary.conf",)

    def server(self, given):
        return dict(fixed=given["fixed"])

    def eal_argv(self, native):
        # each device of `allow` becomes an --allow=<device> of EAL's (lib/ff_config.c dpdk_args_setup())
        devices, = (line.partition("=")[2] for line in written(native, "fstack.ini").splitlines()
                    if line.startswith("allow="))
        return [word for device in devices.split(",") for word in ("-a", device)]


STACK = FStack()
