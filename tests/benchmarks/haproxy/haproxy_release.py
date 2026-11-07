"""The release facts of HAProxy's pinned source, for the build-identity checks
before any VM boots (host.py build_identity; moved from
benchmarks/haproxy/tests/build_matrix.py release_version).

    haproxy_release.py TARBALL VERSION OUTPUT

Writes OUTPUT (JSON): the release VERSION, HAPROXY_VERSION and HAPROXY_DATE as
the Makefile derives them with IGNOREGIT=1 (the binary embeds both), and the
tarball's sha256. Run by default.nix on .#benchmarks.haproxy.source.
"""
import hashlib
import json
from pathlib import Path
import sys
import tarfile


def release_version(tarball, version):
    """(HAPROXY_VERSION, HAPROXY_DATE) of the release tarball."""
    with tarfile.open(tarball) as archive:
        def read(name):
            return archive.extractfile(f"haproxy-{version}/{name}").read().decode().splitlines()
        subvers = [line for line in read("SUBVERS") if "$Format" not in line][:1]
        verdate = [line for line in read("VERDATE") if not line.startswith("$Format")][:1]
        if read("VERSION")[:1] != [version]:
            raise ValueError("release VERSION mismatch")
        if not verdate:
            raise ValueError("release VERDATE missing")
        return version + "".join(subvers), verdate[0].split(" ")[0].replace("-", "/")


def facts(tarball, version):
    haproxy_version, date = release_version(tarball, version)
    return dict(version=version, haproxy_version=haproxy_version, date=date,
                sha256=hashlib.sha256(Path(tarball).read_bytes()).hexdigest())


def main(tarball, version, output):
    Path(output).write_text(json.dumps(facts(tarball, version), indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
