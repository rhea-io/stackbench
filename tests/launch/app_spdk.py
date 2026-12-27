"""SPDK's NVMe/TCP target in a cell: its configuration, <dir>/config.json, for the input's load, and its JSON-RPC
socket, <dir>/rpc.sock. The input's "connections" are I/O queue pairs, the clients' admin queue pairs beside them."""
from dataclasses import dataclass
import json
from pathlib import Path

import spdk_server
import stacks
from stacks import require

from parts import App

# The longest path of a Unix socket (sockaddr_un's sun_path less its NUL).
UNIX_PATH = 107


@dataclass(kw_only=True)
class Spdk(App):
    subnqn: str
    nsid: int
    blocks: int
    bdev: str
    block_size: int
    in_capsule_data_size: int
    c2h_success: bool

    name, stop, listen_backlog = spdk_server.NAME, spdk_server.STOP, spdk_server.LISTEN_BACKLOG
    requirements = (stacks.OWNERS_ON_EAL_LCORES,)
    # the campaign's rule for every stack
    buffers = 32 << 20
    # The runtime directory of the EAL that SPDK starts where the stack has started none (SPDK's --file-prefix).
    leftovers = ("/var/run/dpdk/spdk_pid*",)

    @property
    def settings(self):
        return dict(bdev=self.bdev, blocks=self.blocks, block_size=self.block_size, max_queue_depth=128,
                    max_io_size=131072, in_capsule_data_size=self.in_capsule_data_size)

    def sized(self, given, owners):
        """The target's configuration and memory in MiB (spdk_server.launch_config()) for the input's checked
        settings."""
        chosen = given["app"]
        bdev, depth, capsule = (chosen[name] for name in ("bdev", "max_queue_depth", "in_capsule_data_size"))
        require(bdev in spdk_server.BDEVS, f"app: bdev is {bdev!r}, not one of {', '.join(spdk_server.BDEVS)}")
        # what SPDK would replace with a value of its own and go on; it refuses to start with other wrong ones
        require(2 <= depth <= 65535, f"app: max_queue_depth {depth} is not 2 to 65535")
        require(0 <= capsule <= chosen["max_io_size"], f"app: in_capsule_data_size {capsule} is not 0 to max_io_size, "
                f"{chosen['max_io_size']}")
        return spdk_server.launch_config(chosen, self.connections, owners, self.port, subnqn=self.subnqn,
                                         nsid=self.nsid, c2h_success=self.c2h_success)

    def hugepages(self, stack, given, owners):
        return spdk_server.own_pages(stack, self.sized(given, owners)[1])

    def command(self, variant, given, owners, native_args, cores):
        # the owners' CPUs on every stack: EAL binds SPDK's reactors where SPDK starts it, whatever binds the owners
        cpus, directory = given["cpus"][:owners], Path(given["dir"])
        config, mem_mib = self.sized(given, owners)
        path, rpc = directory / spdk_server.CONFIG_FILE, directory / spdk_server.RPC_SOCKET
        require(len(str(rpc).encode()) <= UNIX_PATH, f"dir is too long: {rpc} is over the {UNIX_PATH} bytes of a Unix "
                "socket's path")
        # A stack that sizes a connection's buffers by what the application asks for would keep utcp's 2 MiB; the others
        # refuse any request alike and keep their own (guest.py FIXED_RECEIVE_BUFFERS, CAPPED_RECEIVE_BUFFERS).
        config["socket_buffers"] = given["buffers"]
        argv = spdk_server.argv(variant, owners, cpus, mem_mib, rpc, path, native_args)
        path.write_text(json.dumps(spdk_server.target_config(config, given["address"]), indent=2) + "\n")
        return argv

    def ready(self, stack):
        """Its log's READY_LINE, on stderr, which the C library does not buffer, in place of evalsync: its worker says
        READY and never MEASURING. The stack's own line must be there too, in either order: the stack's may be on
        stdout, and a runner may keep the streams apart and join them."""
        line, first = r"bench ready\.", stack.get("log")
        either = line if first is None else rf"(?:{first})[\s\S]*{line}|{line}[\s\S]*(?:{first})"
        return {key: value for key, value in stack.items() if key != "evalsync"} | dict(log=either)


APP = Spdk
