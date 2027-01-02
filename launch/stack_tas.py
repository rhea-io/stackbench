"""TAS in a cell: tas-dp on CPUs of its own, the slow path's and then one per application thread for the fast path; the
application reaches it through shared memory, with nothing to configure.

tas-dp maps its shared memory, native.tas_shared_gib(), and its state of 32 MiB (tas.h FLEXNIC_INTERNAL_MEM_SIZE) from
/dev/hugepages (include/tas_memif.h FLEXNIC_HUGE_PREFIX), the host's 2 MiB pages, beside EAL's --socket-mem: 2,576
pages. SPDK takes its own from that EAL, 445 with 16 connections. tas-dp has no signal handler and so removes none of
its files.

A connection's window has no scale in the original, so 64 KiB each way is the most it can use, on SPDK, too. The fixed
version has one and gets SPDK's 32 MiB: up to 24 connections in the same pages, 512 more for each GiB beyond.
"""
from signal import SIGTERM

from stacks.native import TAS_INFO, TAS_SHARED_GIB, check_eal_devices, tas_buffer, tas_shared_gib

from parts import Stack, dpdk_host, dpdk_losses, process

# tas-dp's last word before it serves applications (slow/kernel.c signal_tas_ready): by then every fast-path thread
# runs (main waits for them) and tas_info says ready (tas.c), which native.daemon_ready() looks at in the live tests.
READY = "TAS ready"
# Its shared memory (shm.c), then EAL's pages of either size and runtime directory.
LEFTOVERS = (TAS_INFO, "/dev/hugepages/tas_memory", "/dev/hugepages/tas_internal", "/dev/hugepages1G/rtemap_*",
             "/dev/hugepages/rtemap_*", "/var/run/dpdk/rte")


class Tas(Stack):
    def server(self, given):
        return dict(fixed=given["fixed"])

    def hugepages(self, given):
        buffer = tas_buffer(given["buffers"], given["fixed"])
        return {2048: (tas_shared_gib(given["connections"], buffer) - TAS_SHARED_GIB) * 512}

    def host(self, given, configured):
        nic = given["nic"]
        eal = [arg[len("--dpdk-extra="):] for arg in configured.daemon.argv if arg.startswith("--dpdk-extra=")]
        check_eal_devices(eal, nic["pci"], "tas's EAL arguments",
                          driver=nic["driver"], settings=given.get("tuning"), include_nic_devargs=False)
        return dpdk_host(given, LEFTOVERS) | dict(ring_losses=dpdk_losses(given))

    def before(self, given, configured):
        daemon = configured.daemon
        return [process("tas-dp", daemon.argv, {}, daemon.cpus, dict(log=READY), SIGTERM)]


STACK = Tas()
