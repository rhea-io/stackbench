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
        # each device of `allow` becomes an --allow=<device> of EAL's (lib/ff_config.c dpdk_args_setup());
        # with devargs, render() puts --allow=<device> into extra_eal_args instead because allow= splits on commas.
        lines = written(native, "fstack.ini").splitlines()
        argv = [word for line in lines if line.startswith("allow=")
                for device in line.partition("=")[2].split(",") for word in ("-a", device)]
        for line in lines:
            if line.startswith("extra_eal_args="):
                for token in line.partition("=")[2].split():
                    if token.startswith("--allow="):
                        argv.extend(["-a", token.partition("=")[2]])
                    else:
                        argv.append(token)
        return argv


STACK = FStack()
