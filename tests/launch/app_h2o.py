"""h2o in a cell: its h2o.conf and documents, /small among them, are under "dir"."""
import h2o_server
from parts import App

# How long h2o lets a connection idle: longer than any load, where its defaults (5 s, 10 s) could close a connection
# that a slow stack stalls.
IDLE_SECONDS = 3600


class H2O(App):
    name, stop, listen_backlog = h2o_server.NAME, h2o_server.STOP, h2o_server.LISTEN_BACKLOG

    def command(self, variant, given, owners, native_args, cores):
        docs = h2o_server.write_documents(given["dir"])
        return h2o_server.argv(variant, given["dir"], given["address"], given["port"], docs, owners, native_args,
                               cores=cores, connections=given["connections"], idle_seconds=IDLE_SECONDS)


APP = H2O()
