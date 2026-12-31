"""h2o in a cell: its h2o.conf and documents, /small among them, are under "dir"."""
from dataclasses import dataclass

import h2o_server
from parts import App

# How long h2o lets a connection idle: longer than any load, where its defaults (5 s, 10 s) could close a connection
# that a slow stack stalls.
IDLE_SECONDS = 3600


@dataclass(kw_only=True)
class H2O(App):
    path: str
    body_bytes: int

    name, stop, listen_backlog = h2o_server.NAME, h2o_server.STOP, h2o_server.LISTEN_BACKLOG
    buffers = 64 << 10

    def command(self, variant, given, owners, native_args, cores):
        docs = h2o_server.write_documents(given["dir"], path=self.path, body_bytes=self.body_bytes)
        return h2o_server.argv(variant, given["dir"], given["address"], self.port, docs, owners, native_args,
                               privileged=given["privileged_daemon"], cores=cores, connections=self.connections,
                               idle_seconds=IDLE_SECONDS)


APP = H2O
