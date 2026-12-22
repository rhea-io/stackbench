"""gVisor's netstack in a cell: it lives in the application and takes whole frames from an AF_PACKET socket on the
interface, at the interface's MTU, so it needs no hugepages and no module.

The kernel driver keeps the port and the kernel sees every frame too: the interface must have no IPv4 address ("shared"),
or the kernel answers the clients' SYNs with resets. The library refuses an interface with TSO, GSO, GRO or LRO on
(stacks/gvisor/bridge/lifecycle.go checkOffloads()). It names no count of retransmitted segments.
"""
from stacks.platform import GVISOR_OFFLOADS

from parts import Stack


class Gvisor(Stack):
    def host(self, given, native):
        return dict(nic="shared", offloads=list(GVISOR_OFFLOADS))


STACK = Gvisor()
