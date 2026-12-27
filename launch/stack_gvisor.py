"""gVisor's netstack in a cell: it lives in the application and takes whole frames from an AF_PACKET socket on the
interface, at the interface's MTU, so it needs no hugepages and no module.

The kernel driver keeps the port and the kernel sees every frame too: the interface must have no IPv4 address ("shared"),
or the kernel answers the clients' SYNs with resets. The library refuses an interface with LRO on
(stacks/gvisor/bridge/lifecycle.go checkOffloads()). If the interface's GSO is on, the stack hands it large segments;
the line "gvisor gso: by=host max_size=N" says so when it starts, by=software that the stack cuts them itself. It names
no count of retransmitted segments.

By default, Netstack limits each TCP connection to a 4 MiB send buffer and a 32 MiB receive buffer.
Setting GVISOR_SEND_BUFFER fixes the initial and maximum send buffer size and raises the receive limit to 64 MiB.
GVISOR_RECEIVE_BUFFER fixes the receive buffer. The peer may fill half of it, so the small applications set 128 KiB for 64.
SPDK sets it to 32 MiB and requests a 32 MiB receive window, which needs twice that much buffer space.
"""
from stacks.platform import GVISOR_OFFLOADS

from parts import Stack


class Gvisor(Stack):
    def host(self, given, native):
        return dict(nic="shared", offloads=list(GVISOR_OFFLOADS))


STACK = Gvisor()
