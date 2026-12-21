"""The release facts of HAProxy's pinned source, for the build-identity checks
before any VM boots (host.py build_identity; moved from
benchmarks/haproxy/tests/build_matrix.py release_version).

    haproxy_release.py TREE VERSION OUTPUT

Writes OUTPUT (JSON): the release VERSION, HAPROXY_VERSION and HAPROXY_DATE as
the Makefile derives them with IGNOREGIT=1 (the binary embeds both), the
abbreviated commit SUBVERS names, and upstream_hash, the SRI sha256 hash of the
tree's NAR serialisation, as upstream.json's hash pins it. Run by default.nix on
.#benchmarks.haproxy.source, the release archive as libs.fetchUpstream unpacks it.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import sys


def release_version(tree, version):
    """(HAPROXY_VERSION, HAPROXY_DATE, abbreviated commit) of the release tree."""
    def read(name):
        return (Path(tree) / name).read_text().splitlines()
    subvers = re.fullmatch(r"-([0-9a-f]{7,40})", (read("SUBVERS") or [""])[0])
    verdate = [line for line in read("VERDATE") if not line.startswith("$Format")][:1]
    if read("VERSION")[:1] != [version]:
        raise ValueError("release VERSION mismatch")
    if not subvers:
        raise ValueError("release SUBVERS names no commit")
    if not verdate:
        raise ValueError("release VERDATE missing")
    return f"{version}-{subvers.group(1)}", verdate[0].split(" ")[0].replace("-", "/"), subvers.group(1)


def nar_hash(tree):
    """The SRI sha256 hash of the NAR serialisation of <tree> (`nix hash path`)."""
    digest = hashlib.sha256()

    def string(data):
        digest.update(len(data).to_bytes(8, "little") + data + b"\0" * (-len(data) % 8))

    def node(path):
        string(b"(")
        if path.is_symlink():
            for data in (b"type", b"symlink", b"target", os.fsencode(os.readlink(path))):
                string(data)
        elif path.is_dir():
            string(b"type")
            string(b"directory")
            for name in sorted(os.listdir(path), key=os.fsencode):
                for data in (b"entry", b"(", b"name", os.fsencode(name), b"node"):
                    string(data)
                node(path / name)
                string(b")")
        else:
            string(b"type")
            string(b"regular")
            if path.stat().st_mode & 0o100:
                string(b"executable")
                string(b"")
            string(b"contents")
            string(path.read_bytes())
        string(b")")

    string(b"nix-archive-1")
    node(Path(tree))
    return "sha256-" + base64.b64encode(digest.digest()).decode()


def facts(tree, version):
    haproxy_version, date, commit = release_version(tree, version)
    return dict(version=version, haproxy_version=haproxy_version, date=date, commit=commit,
                upstream_hash=nar_hash(tree))


def main(tree, version, output):
    Path(output).write_text(json.dumps(facts(tree, version), indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
