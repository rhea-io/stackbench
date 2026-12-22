"""Seastar in a cell: EAL and one shard per owner live in the application, each shard on its owner's CPU, all of their
memory taken at the start (--memory, from /dev/hugepages). It shows no count of retransmitted segments to a command."""
from stacks import HUGEPAGES

from parts import EalStack

# --memory, in MiB, by arithmetic and not by measurement. A shard whose memory is used up ends the process. Of it
#   - DPDK gets 64, and 4 a shard (src/core/dpdk_rte.cc eal::mem_size()), and a shard's receive ring 8 at MTU 1500 or 64
#     at 9000 (src/net/dpdk.cc: twice the ring, 4 KiB a buffer);
#   - memcached's items get up to 1024 (its -m): its variant alone shares its allocator with Seastar;
#   - the rest is for queued data. A connection may queue 32 each way (tcp.hh), 256 of them 16 GiB, which no host here
#     has; with small requests each has about one in flight. PER_CONNECTION is room for 3,000 unread segments, a 4 KiB
#     buffer each. SPDK's 16 connections could fill their windows both ways, received data at two bytes a byte: 1536.
# 256 connections: 4096.
APPLICATION, PER_CONNECTION, LEAST = 1024, 12, 4096
# DPDK's 2 MiB pages beyond its part of --memory: the port's rings and EAL's heap.
SPARE_PAGES = 256


def memory(connections):
    return max(LEAST, APPLICATION + PER_CONNECTION * connections)


class Seastar(EalStack):
    def server(self, given):
        return dict(memory=f"{memory(given['connections'])}M")

    def hugepages(self, given):
        return {2048: max(0, memory(given["connections"]) // 2 + SPARE_PAGES - HUGEPAGES["seastar"][2048])}

    def eal_argv(self, native):
        # its -a (src/core/dpdk_rte.cc eal::init())
        return ["-a", native.args[native.args.index("--dpdk-allow") + 1]]


STACK = Seastar()
