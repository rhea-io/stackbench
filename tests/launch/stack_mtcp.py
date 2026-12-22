"""mTCP in a cell: EAL lives in the application, with one network thread per owner on the owner's CPU.

It finds its address by the name of a kernel interface (mtcp.conf's `port`) and its DPDK port by that interface's MAC
address (stacks/mtcp/mtcp/io_module.c SetNetEnv()), so a dummy interface carries both while the NIC's own has no
address: "dummy", its name. No namespace is needed: only an interface of that name counts, and EAL probes only
`eal_allow`, so there is one DPDK port to find. Each network thread writes a log, log_<owner>, into the working
directory (core.c). Our builds of it count no retransmitted segments.
"""
from stacks import HUGEPAGES
from stacks.native import MTCP_PORT, mtcp_tables

from parts import EalStack, written

# 2 MiB pages. Of an owner beside its buffers: 16,384 packet buffers of 16 KiB (dpdk_module.c NB_MBUF, MBUF_SIZE), 125
# a page. Of the process for all else: EAL's heap, the port's rings, the tables of streams.
PACKET_PAGES, SPARE_PAGES = 132, 512


class Mtcp(EalStack):
    writes_here = True
    # 9018 (dpdk_module.c port_conf)
    sets_mtu = True

    def hugepages(self, given):
        # A send and a receive buffer of 1 MiB for each of max_num_buffers, a page each: with its header a buffer is
        # larger than half a page, and DPDK puts no object across two. 256 connections: 2 x 512 pages, 2 GiB an owner.
        _, buffers = mtcp_tables(given["connections"])
        pages = given["app"]["threads"] * (2 * buffers + PACKET_PAGES) + SPARE_PAGES
        return {2048: max(0, pages - HUGEPAGES["mtcp"][2048])}

    def eal_argv(self, native):
        # its one use of the configuration in EAL's arguments that pick devices (io_module.c)
        device, = (line.partition("= ")[2] for line in written(native, "mtcp.conf").splitlines()
                   if line.startswith("eal_allow "))
        return ["-a", device]

    def host(self, given, native):
        return super().host(given, native) | dict(dummy=MTCP_PORT)


STACK = Mtcp()
