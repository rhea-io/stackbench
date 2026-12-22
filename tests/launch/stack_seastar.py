"""Seastar in a cell: EAL and one shard per owner live in the application, each shard on its owner's CPU, all of their
memory taken at the start (--memory, from /dev/hugepages). It shows no count of retransmitted segments to a command."""
from stacks import HUGEPAGES

from parts import EalStack

# --memory, in MiB. A shard whose memory is used up ends the process. By the measurement of one shard of 1 GiB on a port
# without a NIC (what the mlx5 driver itself takes is not in it), a shard of C connections needs
#     F + 20 + C x (1/64 + received + sent)
# with F, its buffer pools, EAL and runtime, 105 at MTU 1500 and 168 at 9000, and 20 its free floor; received, unread
# data, 4,480 B a segment however small, or 3.06 B a byte in full ones at 1500 and 2.33 at 9000; sent, unacknowledged
# data, at most 2 B a byte. Beside that memcached's items get up to 1024 (its -m): its variant alone shares its
# allocator with Seastar.
#   - 256 connections: with memcached's items 11.5 are left for each, 2,700 unread segments; a client with small
#     requests has about one in flight. Their windows (tcp.hh: 32 each way) would take far more than a host here has.
#   - SPDK's 16 with every window full both ways: 2716 at MTU 1500, 2405 at 9000.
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
