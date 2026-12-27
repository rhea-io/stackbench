"""How knot-bench (benchmarks/knot) starts and stops on every stack: the one statement of it, for the guest module
(guest.py) and for bin/stackbench-launch (tests/launch), each of which has this file beside it; and the configuration of
the launcher's, one zone in a file (the live tests' zones are knot_zones.py's)."""
from pathlib import Path
from signal import SIGTERM

NAME = "knot-bench"
EXECUTABLE = "bin/knot-bench"
STOP = SIGTERM
# Its listen() on the load port (benchmarks/knot/port/runtime.c KB_BACKLOG).
LISTEN_BACKLOG = 4096
# The most --max-clients and --idle-ms take (runtime.c kb_controller()).
MOST_CLIENTS, MOST_IDLE_MS = 4096, 600_000
CONF = "knot.conf"


def argv(variant, config, address, port, owners, idle_ms, max_clients, native_args=()):
    """knot-bench of the variant <variant> (its store path) with <owners> owners on <address>:<port>, serving the zones of
    the configuration <config>. An owner closes a connection <idle_ms> after its last whole query or answer, and one
    beyond <max_clients> at once. The stack's native arguments follow a standalone `--` (stack_controller_run splits
    knot-bench's arguments there). It has no option that binds an owner to a CPU (runtime.c: every worker's cpu is -1)."""
    command = [f"{variant}/{EXECUTABLE}", "--config", str(config), "--address", address, "--port", str(port),
               "--workers", str(owners), "--idle-ms", str(idle_ms), "--max-clients", str(max_clients)]
    return command + ["--", *native_args] if native_args else command


def write_config(directory, zone, file):
    """<directory>/knot.conf, its path: the zone <zone> from <file>. knot-bench reads a zone once; it never signs it, writes
    it, checks more than what a zone must have or opens a journal (benchmarks/knot/port/engine.c load_zones()), so there
    is nothing to turn off. `storage` is where a database of Knot's would be."""
    config = Path(directory) / CONF
    config.write_text(f'database:\n  storage: "{directory}"\nzone:\n  - domain: {zone}\n    file: "{file}"\n')
    return config
