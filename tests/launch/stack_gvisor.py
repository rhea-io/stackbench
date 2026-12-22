"""gVisor's netstack in a cell: it lives in the application and takes whole frames from an AF_PACKET socket on the
interface, at the interface's MTU, so it needs no hugepages and no module.

The kernel driver keeps the port and the kernel sees every frame too: the interface must have no IPv4 address ("shared"),
or the kernel answers the clients' SYNs with resets. The library refuses an interface with TSO, GSO, GRO or LRO on
(stacks/gvisor/bridge/lifecycle.go checkOffloads()). It names no count of retransmitted segments.

It has no setting for a connection's buffers: they are what the application asks for with SO_RCVBUF and SO_SNDBUF, twice
that as on Linux and at most 64 MiB (stacks/gvisor/bridge/core.go maxBufferSize), of which the window is half. So SPDK
asks for what its connections must hold (app_spdk.py). An accepted connection takes over its listener's receive buffer
alone: its send buffer starts at 1 MiB and grows with the congestion window, twice that, up to the same maximum
(upstream/pkg/tcpip/transport/tcp/endpoint.go computeTCPSendBufferSize()).
"""
from stacks.platform import GVISOR_OFFLOADS

from parts import Stack


class Gvisor(Stack):
    def host(self, given, native):
        return dict(nic="shared", offloads=list(GVISOR_OFFLOADS))


STACK = Gvisor()
