"""knot-bench's configuration and zones, as today's harness wrote them
(benchmarks/knot/tests/mlx5_guest.py): example.test from the fixture plus 192
bulk TXT records, other.invalid from its fixture, and defaults.test under a
template with a default TTL and a skipped TXT record. Standard library only."""
from pathlib import Path

BULK_RECORDS = 192
DEFAULTS_ZONE = ("$ORIGIN defaults.test.\n@ IN SOA ns hostmaster 1 3600 600 86400 60\n@ IN NS ns\n"
                 "ns IN A 203.0.113.53\nwww IN A 203.0.113.90\nwww IN TXT \"skip this record\"\n"
                 "explicit 123 IN A 203.0.113.123\n")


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
