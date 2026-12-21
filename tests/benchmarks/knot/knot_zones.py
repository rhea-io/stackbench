"""knot-bench's configuration and zones, as today's harness wrote them
(benchmarks/knot/tests/mlx5_guest.py): example.test from the fixture plus 192
bulk TXT records, other.invalid from its fixture, and defaults.test under a
template with a default TTL and a skipped TXT record. Standard library only.

The stock case's knotd (knotd()) serves the same zones from the same
database, its server section mapping knot-bench's launch options onto knotd's
(Knot DNS 3.6.2: knot/conf/schema.c, knot/server/tcp-handler.c):
- --workers N: tcp-workers N, with tcp-reuseport on, a listener of its own
  per TCP worker as knot-bench's owners have; udp-workers 1 and
  background-workers 1, the fewest knotd runs (the load is TCP only). With
  tcp-reuseport on, knotd pins TCP worker k to the absolute CPU k modulo its
  online CPUs (tcp_master, pthread_setaffinity_np), as it pins UDP worker k in
  any case (udp-handler.c udp_master), whatever CPUs it was launched on (the
  guest's taskset of the target CPUs); its other threads keep those. So its
  workers are on the target CPUs, one TCP worker on each, only where those are
  0..N-1, as the guest's are (stacks.roles), and outside them anywhere else,
  e.g. on a bare-metal site's owner CPUs (stacks.site_roles): guest.py refuses
  such a case before knotd starts and judges every thread's CPUs once it runs.
- --max-clients M per owner: tcp-max-clients M * N, knotd's cap of all
  workers; each worker gets tcp-max-clients / tcp-workers. At the cap knotd
  stops accepting: the excess waits in the listener's backlog (knotd's is 10)
  instead of being closed (knot_peer.throttle_phase).
- --idle-ms T, knot-bench's one deadline of a connection (idle, then its next
  query whole, or its answer's send): tcp-io-timeout T, knotd's bound of
  receiving one query once its first byte arrived and of sending one answer
  (during which the worker serves no other connection), and tcp-idle-timeout
  knotd_idle_seconds(T), whole seconds between queries. knotd's watchdog
  keeps seconds only and its worker sweeps it every KNOTD_SWEEP_SECONDS, so a
  connection idle for tcp-idle-timeout - 1 s or less is never closed, and one
  idle for longer is closed within knotd_close_seconds().
"""
import math
from pathlib import Path

BULK_RECORDS = 192
DEFAULTS_ZONE = ("$ORIGIN defaults.test.\n@ IN SOA ns hostmaster 1 3600 600 86400 60\n@ IN NS ns\n"
                 "ns IN A 203.0.113.53\nwww IN A 203.0.113.90\nwww IN TXT \"skip this record\"\n"
                 "explicit 123 IN A 203.0.113.123\n")
# knotd's TCP_SWEEP_INTERVAL (knot/server/tcp-handler.c): its workers sweep idle connections at most this often,
# and at least once in two of these (a poll waits at most one, and the sweep is due one after the last).
KNOTD_SWEEP_SECONDS = 2
KNOTD_CONFIG = "knotd.conf"


def write(directory, fixtures):
    """Write knot.conf, example.zone and defaults.zone into `directory` (also the
    server's database storage); returns the configuration's path."""
    directory, fixtures = Path(directory), Path(fixtures)
    directory.mkdir(parents=True, exist_ok=True)
    defaults = directory / "defaults.zone"
    defaults.write_text(DEFAULTS_ZONE)
    zone = directory / "example.zone"
    zone.write_bytes((fixtures / "example.test.zone").read_bytes() + "".join(
        f'bulk IN TXT "{i:03d}{"x" * 200}"\n' for i in range(BULK_RECORDS)).encode())
    config = directory / "knot.conf"
    config.write_text(f"database:\n  storage: {directory}\ntemplate:\n  - id: defaults\n"
                      "    default-ttl: 90\n    zonefile-skip: [TXT]\nzone:\n"
                      f"  - domain: example.test\n    file: {zone}\n"
                      f"  - domain: other.invalid\n    file: {fixtures / 'other.invalid.zone'}\n"
                      f"  - domain: defaults.test\n    template: defaults\n    file: {defaults}\n")
    return config


def knotd_idle_seconds(idle_ms):
    """knotd's tcp-idle-timeout for knot-bench's --idle-ms: the fewest whole seconds that never close a
    connection idle for `idle_ms` (its watchdog's seconds precision costs up to one)."""
    return math.ceil(idle_ms / 1000) + 1


def knotd_close_seconds(idle_seconds):
    """The most a connection idle since its last query stays open under knotd's tcp-idle-timeout
    `idle_seconds`: that timeout, two of knotd's sweep intervals and a second's margin."""
    return idle_seconds + 2 * KNOTD_SWEEP_SECONDS + 1


def knotd(config, address, port, workers, max_clients, idle_ms):
    """Write knotd's configuration next to knot-bench's `config` (write()): its database and zones
    after a server section of knot-bench's launch options (the module's docstring) listening on
    `address`@`port`, its run directory (pid file, control socket) the configuration's, and its log
    on stdout. Returns its path."""
    config = Path(config)
    server = (f"server:\n  rundir: {config.parent}\n  listen: {address}@{port}\n"
              f"  tcp-workers: {workers}\n  udp-workers: 1\n  background-workers: 1\n  tcp-reuseport: on\n"
              f"  tcp-max-clients: {max_clients * workers}\n  tcp-io-timeout: {idle_ms}\n"
              f"  tcp-idle-timeout: {knotd_idle_seconds(idle_ms)}\n"
              "log:\n  - target: stdout\n    any: info\n")
    path = config.parent / KNOTD_CONFIG
    path.write_text(server + config.read_text())
    return path
