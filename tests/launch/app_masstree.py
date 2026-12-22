"""Masstree's mtd in a cell."""
import masstree_server
from parts import App


class Masstree(App):
    name, stop, listen_backlog = masstree_server.NAME, masstree_server.STOP, masstree_server.LISTEN_BACKLOG

    def command(self, variant, given, owners, native_args, cores):
        return masstree_server.argv(variant, owners, given["port"], native_args, cores)


APP = Masstree()
