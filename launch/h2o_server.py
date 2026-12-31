"""How h2o (benchmarks/h2o) starts and stops on every stack, its configuration file included: the one statement
of it, for the guest module (guest.py) and for bin/stackbench-launch (launch), each of which has this file
and h2o_documents.py beside it."""
import hashlib
import json
import os
from pathlib import Path
from signal import SIGTERM

import h2o_documents as documents

NAME = "h2o"
EXECUTABLE = "bin/h2o"
STOP = SIGTERM
# Its listen() on the load port (benchmarks/h2o/include/h2o.h H2O_SOMAXCONN).
LISTEN_BACKLOG = 65535
# Its configuration file, in the directory it is started for.
CONF = "h2o.conf"
# What max-connections allows beyond the load's connections: h2o stops accepting at its limit.
SPARE_CONNECTIONS = 1024


def h2o_conf(address, port, docs, threads, user=None, cores=(), connections=None, idle_seconds=None):
    """h2o.conf (YAML): <threads> event-loop threads, a SO_REUSEPORT listener each on
    <address>:<port>, HTTP/1.1 static files from <docs>, run as <user> if given. With <cores>, one CPU per
    thread, h2o binds thread k to cores[k], which only a stack of the executor's STACK_WORKER_THREAD_AFFINITY
    takes. With <connections>, it accepts that many and SPARE_CONNECTIONS more (its default: 1024 in all). With
    <idle_seconds>, a connection may wait that long for its next request, or for the client to take a response
    (its defaults: 5 s, http1-request-io-timeout, and 10 s, http1-request-timeout, both of which run on an idle
    keep-alive connection: lib/http1.c reqread_start()). It has no limit on a connection's requests."""
    lines = ([f"user: {user}"] if user else []) + [
        f"num-threads: {list(cores) if cores else threads}",
        "tcp-reuseport: ON",
        "tcp-fastopen: 0",
        "http1-upgrade-to-http2: OFF"]
    if connections is not None:
        lines.append(f"max-connections: {connections + SPARE_CONNECTIONS}")
    if idle_seconds is not None:
        lines += [f"http1-request-timeout: {idle_seconds}", f"http1-request-io-timeout: {idle_seconds}"]
    lines += [
        "listen:",
        f"  host: {address}",
        f"  port: {port}",
        "hosts:",
        "  default:",
        "    paths:",
        '      "/":',
        f"        file.dir: {docs}"]
    return "\n".join(lines) + "\n"


# The runner's file by path and size. Its client compares every byte of it, and makes them from the path and seed 0
# (Xylem's http payload): another path or size needs its own bytes from there.
RUNNER = {("/small", 64): bytes.fromhex(
    "d7a3485cbd8ddcc5174ce7b3e7e6a6bfacbb71e4d0d08ea7b84837e2205fcbeb"
    "e1e8cc4fedcfb53de4d4a601d8cb15438d34af1c8fd81166d122dcba2a94027e")}


def argv(variant, directory, address, port, docs, threads, native_args=(), *, privileged=None, **settings):
    """h2o of the variant <variant> (its store path), its configuration (h2o_conf(), <settings> its optional
    arguments) written to <directory>/h2o.conf, as root if <privileged> (defaults to this process's identity).
    The stack's native arguments follow a standalone `--` (socket-mux's controller splits h2o's arguments there)."""
    if privileged is None:
        privileged = os.geteuid() == 0
    conf = Path(directory) / CONF
    conf.write_text(h2o_conf(address, port, docs, threads, "root" if privileged else None, **settings))
    command = [f"{variant}/{EXECUTABLE}", "-c", str(conf)]
    return command + ["--", *native_args] if native_args else command


def write_documents(directory, *, path, body_bytes):
    """The live tests' documents under <directory>/docs, the runner's file beside them, and the manifest of all in
    <directory>/documents.json (h2o_documents.py): their directory."""
    docs = Path(directory) / documents.DOCS
    docs.mkdir(exist_ok=True)
    filename = path.removeprefix("/")
    small = RUNNER[path, body_bytes]
    for _, name, body in [*documents.documents(), (None, filename, small)]:
        (docs / name).write_bytes(body)
    manifest = documents.manifest() + [dict(path=path, file=filename, size=len(small),
                                            sha256=hashlib.sha256(small).hexdigest())]
    (Path(directory) / documents.MANIFEST).write_text(json.dumps(manifest, indent=1) + "\n")
    return docs
