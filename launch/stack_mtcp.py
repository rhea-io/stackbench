"""mTCP in a cell: EAL lives in the application, with one network thread per owner on the owner's CPU.

It finds its address by the name of a kernel interface (mtcp.conf's `port`) and its DPDK port by that interface's MAC
address (stacks/mtcp/mtcp/src/io_module.c SetNetEnv()), so a dummy interface carries both while the NIC's own has no
address: "dummy", its name. No namespace is needed: only an interface of that name counts, and EAL probes only
`eal_allow`, so there is one DPDK port to find. Each network thread writes a log, log_<owner>, into the working
directory (core.c). Our builds of it count no retransmitted segments.
"""
from stacks import HUGEPAGES
from stacks.native import MTCP_PORT, mtcp_tables

from parts import EalStack, written

# 2 MiB pages. Of an owner beside its buffers: 8,192 packet buffers of 2,048 B (dpdk_module.c NB_MBUF, BUF_SIZE),
# ~885 a page. Of the process for all else: EAL's heap, the port's rings, the tables of streams.
PACKET_PAGES, SPARE_PAGES = 10, 512
# of a pool's object: rte_mempool_objhdr in a cache line (lib/mempool/rte_mempool.c rte_mempool_calc_obj_size())
OBJECT_HEADER = 64
SMALL_PAGE, LARGE_PAGE = 2 << 20, 1 << 30


class Mtcp(EalStack):
    writes_here = True
    # CONFIG.mtu (dpdk_module.c dpdk_load_module)
    sets_mtu = True

    def hugepages(self, given):
        owners, (_, count, size) = given["app"]["threads"], mtcp_tables(given["connections"], given["buffers"])
        if size < SMALL_PAGE:
            # A pool of max_num_buffers buffers for each direction. DPDK puts a header before each and no object across
            # two pages: 31 of 64 KiB in one, 323 pages a pool, 1.3 GiB an owner.
            pool = -(-count // (SMALL_PAGE // (size + OBJECT_HEADER)))
            pages = owners * (2 * pool + PACKET_PAGES) + SPARE_PAGES
            return {2048: max(0, pages - HUGEPAGES["mtcp"][2048])}
        # A larger buffer must be contiguous in physical memory, which 2 MiB pages are by chance alone: DPDK then finds
        # no room and mTCP exits. It takes a pool of 1 GiB pages where they are enough for all of it, new ones for each
        # (lib/mempool/rte_mempool.c rte_mempool_populate_default(), lib/eal/common/malloc_heap.c try_expand_heap()),
        # its size counted in 2 MiB steps an object. The packet buffers come first, in a page of their own that small
        # pools share. SPDK's 16 connections: 64 send and 64 receive buffers of 34 MiB, 3 pages each, and 1.
        pool = count * (size // SMALL_PAGE + 1) * SMALL_PAGE // LARGE_PAGE + 1
        packets = -(-owners * PACKET_PAGES * SMALL_PAGE // LARGE_PAGE)
        return {1048576: max(0, owners * 2 * pool + packets - HUGEPAGES["mtcp"][1048576])}

    def eal_argv(self, native):
        # its one use of the configuration in EAL's arguments that pick devices (io_module.c)
        device, = (line.partition("= ")[2] for line in written(native, "mtcp.conf").splitlines()
                   if line.startswith("eal_allow "))
        return ["-a", device]

    def host(self, given, native):
        return super().host(given, native) | dict(dummy=MTCP_PORT)


STACK = Mtcp()
