"""IX in a cell: EAL and the dataplane live in the application, owner i on the i-th CPU of ix.cfg's list.

It takes hugepages of both sizes: one 1 GiB page for its packet buffers (dp/core/dpdk.c: 92 x 1024 of 9 KiB, contiguous,
a received frame in each until the application reads it: 4 full windows of 32 MiB at MTU 1500, 25 at 9000), through the
mount of either size EAL finds; 2 MiB ones for EAL's pools and, without a mount, for its own (dp/core/mem.c,
sockets/kern.c), among them a send ring for each of maximum_flow (native.ix_tables()). Of a send ring TCP takes 8,192
segments at most until they are acknowledged (inc/lwip/lwipopts.h TCP_SND_QUEUELEN, two pbufs a segment): 11 MiB at
1500, all 32 at 9000. A release build counts nothing of its TCP (stacks.KNOWN_LIMITATIONS).
"""
from stacks import HUGEPAGES
from stacks.native import eal_argv, ix_tables

from parts import EalStack

# 2 MiB pages beside the send rings: EAL's pools where they find no 1 GiB page (dp/lwip/misc.c, dp/net/tcp_api.c, 740),
# its own tables (sockets/kern.c, 27) and the application's memory from its EAL (SPDK's --mem-size, 445).
OTHER_PAGES = 1500
# A ring's header (sockets/mempool.h MEMPOOL_INITIAL_OFFSET).
RING_HEADER = 64


class Ix(EalStack):
    devargs = True
    # 9018 (dp/core/dpdk.c port_conf)
    sets_mtu = True
    # its control plane's shared memory (dp/core/control_plane.c), which nothing unlinks
    leftovers = ("/dev/shm/ix",)

    def hugepages(self, given):
        # SPDK's 16 connections: 64 rings of 32 MiB, 1025 pages
        rings, _, size = ix_tables(given["connections"], given["buffers"], given["mtu"])
        pages = -(-rings * (size + RING_HEADER) // (2 << 20)) + OTHER_PAGES
        return {2048: max(0, pages - HUGEPAGES["ix"][2048])}

    def eal_argv(self, native):
        return eal_argv(native.to_json())


STACK = Ix()
