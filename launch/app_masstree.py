"""Masstree's mtd in a cell."""
from dataclasses import dataclass

import masstree_server
from parts import App


@dataclass(kw_only=True)
class Masstree(App):
    logging: bool

    name, stop, listen_backlog = masstree_server.NAME, masstree_server.STOP, masstree_server.LISTEN_BACKLOG
    buffers = 64 << 10

    def command(self, variant, given, owners, native_args, cores):
        return masstree_server.argv(variant, owners, self.port, native_args, cores, logging=self.logging)


APP = Masstree
