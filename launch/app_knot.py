"""knot-bench in a cell: DNS over TCP from one zone, whose file is of the store ("data", default.nix), written once for
every stack and start; the launcher writes knot.conf, which names it."""
from dataclasses import dataclass

import knot_server
from stacks import require

from parts import App

# What --max-clients allows beyond the load's connections and as many again, which a load that reconnects may open before
# the server has seen the old ones close: a connection over it is closed at once. For a check beside the load.
SPARE_CLIENTS = 64


@dataclass(kw_only=True)
class Knot(App):
    zone: str
    pattern: str
    names: int

    name, stop, listen_backlog = knot_server.NAME, knot_server.STOP, knot_server.LISTEN_BACKLOG
    buffers = 64 << 10
    # It has no option that binds an owner to a CPU.
    binds = False

    def command(self, variant, given, owners, native_args, cores):
        # each owner's, as all may reach one
        load, most = self.connections, knot_server.MOST_CLIENTS
        require(load + SPARE_CLIENTS <= most, f"{load} connections, more than {most - SPARE_CLIENTS} (knot-bench: "
                f"--max-clients {most} at most)")
        config = knot_server.write_config(given["dir"], self.zone, given["data"]["file"])
        return knot_server.argv(variant, config, given["address"], self.port, owners, knot_server.MOST_IDLE_MS,
                                min(2 * load + SPARE_CLIENTS, most), native_args)


APP = Knot
