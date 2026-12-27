"""F-Stack in a cell: one owner and EAL in the application. SPDK raises only the socket limits;
all applications use the native packet pool. The library writes a primary record outside EAL's directory."""
from parts import EalStack, written


class FStack(EalStack):
    leftovers = ("/var/run/ff_primary.conf",)

    def eal_argv(self, native):
        # each device of `allow` becomes an --allow=<device> of EAL's (lib/ff_config.c dpdk_args_setup())
        devices, = (line.partition("=")[2] for line in written(native, "fstack.ini").splitlines()
                    if line.startswith("allow="))
        return [word for device in devices.split(",") for word in ("-a", device)]


STACK = FStack()
