"""memcached in a cell, without its background threads: the one application CPU would be theirs too, and while one of them
runs, nobody polls a stack that lives in the worker."""
from dataclasses import dataclass

import memcached_server
from parts import App


@dataclass(kw_only=True)
class Memcached(App):
    memory_mb: int
    hashpower: int

    name, stop, listen_backlog = memcached_server.NAME, memcached_server.STOP, memcached_server.LISTEN_BACKLOG
    buffers = 64 << 10
    # It has no option that binds a worker to a CPU.
    binds = False

    def command(self, variant, given, owners, native_args, cores):
        return memcached_server.argv(variant, owners, given["address"], self.port, self.memory_mb,
                                     native_args, privileged=given["privileged_daemon"], connections=self.connections,
                                     options=f"hashpower={self.hashpower},{memcached_server.NO_BACKGROUND}")


APP = Memcached
