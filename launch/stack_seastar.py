"""Seastar in a cell: EAL and one shard per owner live in the application, each shard on its owner's CPU. It copies
every frame between DPDK's packet buffers, in hugepages, and its shards' ordinary memory, all of it taken at the start
(--memory without --hugepages). A connection queues 212,992 bytes to send and receives into 3,737,600, the authors'
constants (include/seastar/net/tcp.hh): no setting changes them. It shows no count of retransmitted segments to a
command."""
from parts import EalStack

# --memory, in MiB. A shard whose memory is used up ends the process. By the measurement of one shard of 1 GiB on a port
# without a NIC, at commit 282fa2a and with its receive buffers in the shard's memory, a shard of C connections needs
#     F + 20 + C x (1/64 + received + sent)
# at MTU 1500 with F, its buffer pools, EAL and runtime, 105, and 20 its free floor; received, unread data, 4,480 B a
# segment however small, or 3.06 B a byte in full ones; sent, unacknowledged data, at most 2 B a byte. A copied segment
# keeps a buffer of its own length instead of a whole receive buffer (src/net/dpdk.cc from_mbuf()). Beside that
# memcached's items get up to 1024 (its -m): its variant alone shares its allocator with Seastar.
#   - 256 connections: with memcached's items 11.2 are left for each, 2,600 unread segments; a client with small
#     requests has about one in flight.
#   - SPDK's 16 with every window full both ways: 307.
APPLICATION, PER_CONNECTION, LEAST = 1024, 12, 4096
# EAL's part, in MiB, and more for each shard. Seastar takes it out of --memory with --hugepages alone
# (src/core/reactor.cc smp::configure(), dpdk_rte.cc eal::mem_size()); here it is DPDK's, beside the shards'.
EAL, EAL_PER_SHARD = 64, 4


def memory(connections, shards):
    return max(LEAST, APPLICATION + PER_CONNECTION * connections) - EAL - EAL_PER_SHARD * shards


class Seastar(EalStack):
    def server(self, given):
        return dict(memory=f"{memory(given['connections'], given['app']['threads'])}M")

    def eal_argv(self, native):
        # its -a (src/core/dpdk_rte.cc eal::init())
        return ["-a", native.args[native.args.index("--dpdk-allow") + 1]]


STACK = Seastar()
