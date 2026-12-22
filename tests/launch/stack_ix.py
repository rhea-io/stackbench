"""IX in a cell: EAL and the dataplane live in the application, owner i on the i-th CPU of ix.cfg's list.

It takes hugepages of both sizes: one 1 GiB page for its packet buffers (dp/core/dpdk.c: 92 x 1024 of 9 KiB, contiguous),
through the mount of either size EAL finds; 2 MiB ones for EAL's pools and, without a mount, for its own (dp/core/mem.c,
sockets/kern.c), among them a send ring of 512 KiB per connection of maximum_flow, which the live tests' pages hold for
every count its listener takes. A release build counts nothing of its TCP (stacks.KNOWN_LIMITATIONS).
"""
from stacks.native import eal_argv

from parts import EalStack


class Ix(EalStack):
    devargs = True
    # 9018 (dp/core/dpdk.c port_conf)
    sets_mtu = True
    # its control plane's shared memory (dp/core/control_plane.c), which nothing unlinks
    leftovers = ("/dev/shm/ix",)

    def eal_argv(self, native):
        return eal_argv(native.to_json())


STACK = Ix()
