"""iip in a cell: EAL and the engines live in the application, one lcore and one engine per owner. It counts no
retransmitted segments.

The rings hold 1,024 frames each way, and each engine holds 512 connections and 8,192 packet buffers. By default a
connection advertises a 1 MiB receive window (IIP_CONF_TCP_RX_BUF_CAPACITY, scale 7) and holds at most 7 queued or
unacknowledged segments (II_CONF_TCP_RING_SLOT_LEN - 1: 9,156 B at path MTU 1,360 with timestamps). IIP_SOCKET_BUFFERS
up to 1 MiB sizes the receive window (64 KiB for the four small applications; send stays at 7 slots). More, SPDK's
32 MiB, changes nothing in iip, which serves it with the 1 MiB window; iip-fixed offers all of it, with scale 10
(native.py IIP_SOCKET_BUFFERS)."""
from parts import EalStack


class Iip(EalStack):
    def eal_argv(self, native):
        # iip's own options follow EAL's, among them an -a of its own: the port's address
        return native.args[:native.args.index("--")]


STACK = Iip()
