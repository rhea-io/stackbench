"""IX in a cell: EAL and the dataplane live in the application, owner i on the i-th CPU of ix.cfg's list.

It takes hugepages of either size, whatever the load: the authors' pools (768 x 1024 packet buffers, dp/core/dpdk.c, and
those of dp/lwip/misc.c and dp/net/tcp_api.c) are 1,640 pages of 2 MiB, the socket layer's tables 200, SPDK's memory from
its EAL up to 957 and a send ring for each connection (maximum_flow, native.py) at most 1,025, all within
stacks.HUGEPAGES. A connection sends from 64 KiB and receives into 2.85 MiB, the authors' constants (native.ix_tcp()): no
setting reaches another size in the original. The fixed version gives SPDK its 32 MiB each way: up to 32 connections, with
an admin queue pair each, in the same pages, 32 more for each one beyond (native.ix_tables()). A release build counts
nothing of its TCP (stacks.KNOWN_LIMITATIONS).
"""
from stacks.native import IX_BUFFERED_FLOWS, eal_argv, ix_tables

from parts import EalStack


class Ix(EalStack):
    devargs = True
    # its control plane's shared memory (dp/core/control_plane.c), which nothing unlinks
    leftovers = ("/dev/shm/ix",)

    def server(self, given):
        return dict(fixed=given["fixed"])

    def hugepages(self, given):
        flows, buffer = ix_tables(given["connections"], given["buffers"], given["fixed"])
        return {2048: (flows - IX_BUFFERED_FLOWS) * buffer >> 21} if buffer else {}

    def eal_argv(self, native):
        return eal_argv(native.to_json())


STACK = Ix()
