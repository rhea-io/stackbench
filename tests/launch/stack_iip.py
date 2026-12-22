"""iip in a cell: EAL and the engines live in the application, one lcore and one engine per owner. It counts no
retransmitted segments.

Its sizes are compile-time ones. A window is 32 MiB, the rings 1,024 frames each way. A connection has at most 256
packets unacknowledged, an engine's all together 3,312 (frameworks/socket-mux/src/iip.c TX_LIMIT, tx_capacity_after()),
of 512 bytes each at MTU 1500 and of a full segment above: 128 KiB and 1.6 MiB at 1500, 2.2 and 28 MiB at 9000."""
from parts import EalStack


class Iip(EalStack):
    def eal_argv(self, native):
        # iip's own options follow EAL's, among them an -a of its own: the port's address
        return native.args[:native.args.index("--")]


STACK = Iip()
