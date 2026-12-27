"""IX in a cell: EAL and the dataplane live in the application, owner i on the i-th CPU of ix.cfg's list.

It takes hugepages of either size, whatever the load: the authors' pools (768 x 1024 packet buffers, dp/core/dpdk.c, and
those of dp/lwip/misc.c and dp/net/tcp_api.c) are 1,640 pages of 2 MiB, the socket layer's tables 200, SPDK's memory from
its EAL up to 957 and a send ring for each connection (maximum_flow, native.py) at most 1,025, all within
stacks.HUGEPAGES. A connection sends from 64 KiB and receives into 2.85 MiB, the authors' constants (native.ix_tcp()): no
setting reaches another size. A release build counts nothing of its TCP (stacks.KNOWN_LIMITATIONS).
"""
from stacks.native import eal_argv

from parts import EalStack


class Ix(EalStack):
    devargs = True
    # its control plane's shared memory (dp/core/control_plane.c), which nothing unlinks
    leftovers = ("/dev/shm/ix",)

    def eal_argv(self, native):
        return eal_argv(native.to_json())


STACK = Ix()
