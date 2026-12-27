"""TAS in a cell: tas-dp on CPUs of its own, the slow path's and then one per application thread for the fast path; the
application reaches it through shared memory, with nothing to configure.

tas-dp maps its shared memory and its state from /dev/hugepages1G, whatever the host's default page size
(include/tas_memif.h FLEXNIC_HUGE_PREFIX): native.tas_shared_gib() and 1 GiB, beside EAL's --socket-mem. It has no
signal handler and so removes none of its files. Its rings are 1,024 descriptors each way (config.c), a frame of any MTU
here in one buffer of 16 KiB (fast/internal.h BUFFER_SIZE).
"""
from signal import SIGTERM

from stacks.native import TAS_INFO, TAS_SHARED_GIB, tas_shared_gib

from parts import Stack, dpdk_host, dpdk_losses, port_mtu, process

# tas-dp's last word before it serves applications (slow/kernel.c signal_tas_ready): by then every fast-path thread
# runs (main waits for them) and tas_info says ready (tas.c), which native.daemon_ready() looks at in the live tests.
READY = "TAS ready"
# Its shared memory (shm.c), then EAL's pages of either size and runtime directory.
LEFTOVERS = (TAS_INFO, "/dev/hugepages1G/tas_memory", "/dev/hugepages1G/tas_internal", "/dev/hugepages1G/rtemap_*",
             "/dev/hugepages/rtemap_*", "/var/run/dpdk/rte")


class Tas(Stack):
    def hugepages(self, given):
        return {1048576: tas_shared_gib(given["connections"], given["buffers"]) - TAS_SHARED_GIB}

    def host(self, given, configured):
        # tas-dp configures the port with 9018, whatever --mtu is (fast/network.c port_conf)
        files = port_mtu(given)
        return dpdk_host(given, LEFTOVERS) | (dict(files=files) if files else {}) | dict(ring_losses=dpdk_losses(given))

    def before(self, given, configured):
        daemon = configured.daemon
        return [process("tas-dp", daemon.argv, {}, daemon.cpus, dict(log=READY), SIGTERM)]


STACK = Tas()
