"""IX in a cell: EAL and the dataplane live in the application, owner i on the i-th CPU of ix.cfg's list.

It takes hugepages of both sizes: 1 GiB ones for its packet buffers (dp/core/dpdk.c), contiguous, a received frame in each
until the application reads it, through the mount of either size EAL finds. Its own 92 x 1024 of 9 KiB hold 25 full windows
of 32 MiB at MTU 9000 but 4 at 1500, where SPDK's 16 connections get 376,832 of 2 KiB, 736 MiB (native.ix_pools()): one
page either way. 2 MiB ones hold EAL's pools and, without a mount, its own (dp/core/mem.c, sockets/kern.c), among them a
send ring for each of maximum_flow (native.ix_tables()). Of a send ring TCP takes 8,192 segments at most until they are
acknowledged (inc/lwip/lwipopts.h TCP_SND_QUEUELEN, two pbufs a segment): 11 MiB at 1500, all 32 at 9000. A release build
counts nothing of its TCP (stacks.KNOWN_LIMITATIONS).
"""
from stacks import HUGEPAGES
from stacks.native import eal_argv, ix_pools, ix_tables

from parts import EalStack

# 2 MiB pages beside the send rings: EAL's pools where they find no 1 GiB page (dp/lwip/misc.c, dp/net/tcp_api.c, 740),
# its own tables (sockets/kern.c, 27) and the application's memory from its EAL (SPDK's --mem-size, 445 with a null
# device and 957 with one of 1 GiB in memory).
OTHER_PAGES = 1750
# The bytes there of an object of each pool native.ix_pools() sizes: a packet buffer's header (dp/core/dpdk.c) and event
# (dp/core/syscall.c), and with DPDK's own headers a pbuf, a tcp_seg and a sock_buf.
OBJECT = dict(packet_buffers=320 + 40, pbufs=192, tcp_segs=192, sock_bufs=96)
# A ring's header (sockets/mempool.h MEMPOOL_INITIAL_OFFSET).
RING_HEADER = 64


class Ix(EalStack):
    devargs = True
    # 9018, or 18 above the input's where native.ix_pools() sizes its packet pool (dp/core/dpdk.c dpdk_init())
    sets_mtu = True
    # its control plane's shared memory (dp/core/control_plane.c), which nothing unlinks
    leftovers = ("/dev/shm/ix",)

    def hugepages(self, given):
        # SPDK's 16 connections: 64 rings of 32 MiB, 1025 pages, and at MTU 1500 the larger pools, 187
        load = given["connections"], given["buffers"], given["mtu"]
        rings, _, size = ix_tables(*load)
        pools = ix_pools(*load, given["app"]["threads"])
        objects = sum(OBJECT[name] * count for name, count in pools.items())
        pages = -(-rings * (size + RING_HEADER) // (2 << 20)) - (-objects // (2 << 20)) + OTHER_PAGES
        # a packet buffer is a frame of the MTU and 146 bytes, in whole KiB (dp/core/dpdk.c DPDK_MBUF_SIZE)
        packets = pools.get("packet_buffers", 0) * (-(-(given["mtu"] + 18 + 146) // 1024) << 10)
        return {2048: max(0, pages - HUGEPAGES["ix"][2048]),
                1048576: max(0, -(-packets // (1 << 30)) - HUGEPAGES["ix"][1048576])}

    def eal_argv(self, native):
        return eal_argv(native.to_json())


STACK = Ix()
