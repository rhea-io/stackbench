"""memcached in a cell, without its background threads: the one application CPU would be theirs too, and while one of them
runs, nobody polls a stack that lives in the worker."""
import memcached_server
from parts import App


class Memcached(App):
    name, stop, listen_backlog = memcached_server.NAME, memcached_server.STOP, memcached_server.LISTEN_BACKLOG
    # It has no option that binds a worker to a CPU.
    binds = False

    def command(self, variant, given, owners, native_args, cores):
        return memcached_server.argv(variant, owners, given["address"], given["port"], memcached_server.MEMORY_MB,
                                     native_args, connections=given["connections"],
                                     options=memcached_server.NO_BACKGROUND)


APP = Memcached()
