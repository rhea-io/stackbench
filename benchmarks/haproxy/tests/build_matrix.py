#!/usr/bin/env python3
"""Build the HAProxy socket-mux variants, check them statically and rebuild them
to prove reproducibility. Nothing here ever runs HAProxy or starts an engine."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import time

BACKENDS = ("linux", "gvisor", "tas", "vpp", "fstack", "seastar", "mtcp", "ix", "demikernel", "caladan")
# Never offered as HAProxy proxy backends (AC-8).
UNSUPPORTED = ("iip",)
ROOT = Path(__file__).resolve().parents[3]
NIX = ["nix", "--extra-experimental-features", "nix-command flakes"]
VERSION = "3.2.0"
IDENTITY = """p: {
  backend = p.backend;
  drvPath = p.drvPath;
  output = toString p;
  backendLibs = if p.backend == "linux" then null else toString p.backendLibs;
  custom_dpdk = toString p.custom_dpdk;
  known_deviations = p.knownDeviations;
  version = p.version;
  src = toString p.src;
  source = toString p.source;
  source_hash = p.source.outputHash;
}"""

# How each backend shows up in the binary. Dynamic engines: the NEEDED library,
# resolved through RUNPATH into backendLibs, must define every symbol with
# <prefix> that HAProxy imports. Static engines: the symbols are defined in the
# binary and in an archive of backendLibs. linux is socket-mux's own linux
# backend (src/linux.c): its locality helpers are also defined by the
# epoll_uring backend (src/epoll_uring.c), its global initialization is not.
LINKS = {
    "linux": dict(defined=("linux_init_global", "linux_init_perfect_locality", "create_perfect_locality_map",
                           "insert_locality_bpf_program"),
                  absent=("epoll_uring_init_global",)),
    "gvisor": dict(library="libgvisor_netstack.so", prefix="gvisor_",
                   undefined=("gvisor_init", "gvisor_socket", "gvisor_epoll_wait")),
    "tas": dict(archived=("tas_init", "tas_socket", "tas_epoll_wait", "flextcp_init")),
    "vpp": dict(library="libvppcom.so", prefix="vppcom_",
                undefined=("vppcom_app_create", "vppcom_session_create", "vppcom_epoll_wait",
                           "vppcom_worker_index")),
    "fstack": dict(archived=("ff_init", "ff_socket", "ff_epoll_wait", "ff_getmaxfd")),
    "seastar": dict(library="libseastar.so", prefix="_ZN7seastar", undefined=("_ZN7seastar12local_engineE",),
                    defined=("mux_seastar_error", "mux_seastar_worker_fini")),
    "mtcp": dict(archived=("mtcp_init_main", "mtcp_create_context", "mtcp_socket", "mtcp_epoll_wait",
                           "mtcp_shutdown", "mtcp_getconf")),
    "ix": dict(archived=("ix_init_global", "ix_init_thread", "ix_socket", "ix_epoll_wait", "ix_shutdown",
                         "ix_get_coreid")),
    "demikernel": dict(library="libdemikernel.so", prefix="demi_",
                       undefined=("demi_init", "demi_socket", "demi_shutdown", "demi_poll")),
    # the executor's per-worker native TLS blocks and its ordinary libc
    # wrappers, not the errno variant
    "caladan": dict(archived=("runtime_init", "thread_set_fsbase", "thread_yield", "tcp_shutdown"),
                    defined=("mux_caladan_run", "stack_exec_backend_tls_attach", "__wrap_malloc"),
                    absent=("__wrap___errno_location",)),
}
# One marker per backend that no other variant may carry.
EXCLUSIVE = {"linux": ("defined", "linux_init_global"), "gvisor": ("needed", "libgvisor_netstack.so"),
             "tas": ("defined", "tas_socket"), "vpp": ("needed", "libvppcom.so"),
             "fstack": ("defined", "ff_socket"), "seastar": ("needed", "libseastar.so"),
             "mtcp": ("defined", "mtcp_socket"), "ix": ("defined", "ix_socket"),
             "demikernel": ("needed", "libdemikernel.so"), "caladan": ("defined", "thread_set_fsbase")}
# The socket-mux build of HAProxy: hook layer, validator, owners and poller.
SOCKET_MUX_SYMBOLS = ("mux_socket", "mux_epoll_wait", "mux_poller_attach_listener", "net_mux_owner_check",
                      "net_fd_range", "net_mux_controller_run", "socket_mux_check_config",
                      "socket_mux_run_owner", "stack_exec_backend_init")
SOCKET_MUX_STRINGS = (b"\0socket-mux\0", b"[socket-mux:%s]", b"[socket-mux:daemon]",
                      b"USE_EPOLL= USE_POLL= USE_LINUX_SPLICE=")


def require(value, message):
    if not value:
        raise ValueError(message)


def run(command, deadline, limit, **kwargs):
    remaining = min(limit, deadline - time.monotonic())
    require(remaining > 0, "matrix deadline exceeded")
    return subprocess.check_output(command, cwd=ROOT, text=True, timeout=remaining, **kwargs)


def nix_build(attribute, deadline, build_timeout, *flags):
    try:
        result = json.loads(run(NIX + ["build", "--no-link", "--print-build-logs", "--json", *flags, attribute],
                                deadline, build_timeout))
    except subprocess.CalledProcessError as error:
        raise ValueError(f"nix build {' '.join(flags + (attribute,))} failed with exit status "
                         f"{error.returncode} (see the log above)") from error
    require(len(result) == 1, "unexpected nix build result")
    output = result[0]["outputs"]["out"]
    return result[0], output["path"] if isinstance(output, dict) else output


def pinned_source():
    text = (ROOT / "benchmarks/haproxy/default.nix").read_text()
    version = re.search(r'^\s*version = "([^"]+)";', text, re.M)
    pinned = re.search(r'source = pkgs\.fetchurl \{.*?hash = "(sha256-[^"]+)";', text, re.S)
    require(version and pinned, "cannot find the pinned HAProxy source in default.nix")
    return version.group(1), pinned.group(1)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def release_version(tarball, version):
    # HAPROXY_VERSION and HAPROXY_DATE as the Makefile derives them with IGNOREGIT=1
    with tarfile.open(tarball) as archive:
        read = lambda name: archive.extractfile(f"haproxy-{version}/{name}").read().decode().splitlines()
        subvers = [line for line in read("SUBVERS") if "$Format" not in line][:1]
        verdate = [line for line in read("VERDATE") if not line.startswith("$Format")][:1]
        require(read("VERSION")[:1] == [version], "release VERSION mismatch")
        require(verdate, "release VERDATE missing")
        return version + "".join(subvers), verdate[0].split(" ")[0].replace("-", "/")


def elf(path, deadline):
    dynamic = run(["readelf", "--dynamic", "--wide", str(path)], deadline, 60)
    needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", dynamic)
    runpath = [entry.replace("$ORIGIN", str(path.parent))
               for paths in re.findall(r"\((?:RUNPATH|RPATH)\)\s+Library r(?:un)?path: \[([^\]]*)\]", dynamic)
               for entry in paths.split(":") if entry]
    # Resolve as the loader would, without running it: every library must come
    # from RUNPATH.
    libraries = {}
    for name in needed:
        found = [Path(entry) / name for entry in runpath if (Path(entry) / name).exists()]
        require(found, f"NEEDED {name} not found in RUNPATH")
        libraries[name] = found[0].resolve()
    return libraries


def symbols(path, deadline, *flags):
    lines = run(["nm", *flags, str(path)], deadline, 60, stderr=subprocess.DEVNULL).splitlines()
    return {line.split()[-1] for line in lines if line.split() and not line.endswith(":")}


def check_link(backend, identity, defined, imported, libraries, deadline):
    spec = LINKS[backend]
    evidence = {}
    for symbol in spec.get("defined", ()) + spec.get("archived", ()):
        require(symbol in defined, f"backend symbol {symbol} not defined in the binary")
    for symbol in spec.get("undefined", ()):
        require(symbol in imported, f"backend symbol {symbol} not imported by the binary")
    for symbol in spec.get("absent", ()):
        require(symbol not in defined, f"binary also carries {symbol}, not only the {backend} backend")
    roots = Path(identity["backendLibs"]).resolve() if identity["backendLibs"] else None
    if "library" in spec:
        name = [n for n in libraries if n == spec["library"] or n.startswith(spec["library"] + ".")]
        require(len(name) == 1, f"backend library {spec['library']} is not NEEDED")
        library = libraries[name[0]]
        require(library.is_relative_to(roots), f"{name[0]} resolves to {library}, outside backendLibs")
        exported = symbols(library, deadline, "--dynamic", "--defined-only")
        wanted = {s for s in imported if s.startswith(spec["prefix"])}
        missing = sorted(wanted - exported)
        require(not missing, f"{name[0]} does not define {missing[:3]}")
        evidence.update(library=str(library), imported_symbols=len(wanted))
    if "archived" in spec:
        archives = sorted({archive.resolve() for archive in roots.glob("lib*/*.a")})
        provided = set()
        for archive in archives:
            provided |= {line.split()[-1] for line in
                         run(["nm", "--defined-only", "-A", str(archive)], deadline, 120,
                             stderr=subprocess.DEVNULL).splitlines() if " T " in line}
        missing = sorted(set(spec["archived"]) - provided)
        require(not missing, f"no backendLibs archive defines {missing}")
        evidence.update(archives=[str(a) for a in archives], symbols=list(spec["archived"]))
    if backend == "linux":
        require(identity["backendLibs"] is None, "linux carries no native stack")
        evidence.update(symbols=list(spec["defined"]))
    for other, (kind, marker) in EXCLUSIVE.items():
        if other == backend:
            continue
        if kind == "defined":
            require(marker not in defined, f"binary also carries the {other} backend ({marker})")
        else:
            require(not any(n == marker or n.startswith(marker + ".") for n in libraries),
                    f"binary also links the {other} backend ({marker})")
    return evidence


def build(backend, deadline, build_timeout, rebuild=False, progress=None):
    """Builds and checks one variant; returns its record. <progress>, if
    given, holds what is known so far (identity, checks passed, durations),
    also once a check failed."""
    started = time.monotonic()
    progress = {} if progress is None else progress
    durations = progress.setdefault("durations", {})
    checks = progress.setdefault("checks", [])
    attribute = f".#benchmarks.haproxy.{backend}"
    progress["attribute"] = attribute
    evaluated = json.loads(run(NIX + ["eval", "--json", attribute, "--apply", IDENTITY], deadline, 120))
    source = {key: evaluated.pop(key) for key in ("version", "src", "source", "source_hash")}
    identity = evaluated
    progress["identity"] = identity
    require(identity["backend"] == backend, "evaluated backend mismatch")
    durations["eval"] = round(time.monotonic() - started, 1)

    # Normal Nix substitution reuses cached dependencies, while derivation identity
    # follows the current checkout. Never use old result links or start a server.
    mark = time.monotonic()
    result, output = nix_build(attribute, deadline, build_timeout)
    require(result["drvPath"] == identity["drvPath"],
            "build/evaluation derivation mismatch (source changed during build?)")
    require(output == identity["output"], "unexpected build output")
    durations["build"] = round(time.monotonic() - mark, 1)
    checks.append("identity")

    path = Path(output)
    executable = path / "bin/haproxy"
    require(executable.is_file() and os.access(executable, os.X_OK), "missing executable bin/haproxy")
    checks.append("executable")

    version, pinned = pinned_source()
    require(version == VERSION and source["version"] == VERSION, f"HAProxy version is not {VERSION}")
    require(source["source_hash"] == pinned, "evaluated source hash differs from default.nix")
    require(source["src"] == source["source"], "derivation does not build the pinned source")
    release_sha256 = base64.b64decode(pinned.split("-", 1)[1]).hex()
    # The tarball is only a build input of the variant: a valid output does
    # not keep it (garbage collection, substitution, a remote builder).
    # Realise the variant's own source, fetching it again if needed.
    mark = time.monotonic()
    _, fetched = nix_build(f"{attribute}.source", deadline, build_timeout)
    durations["source"] = round(time.monotonic() - mark, 1)
    require(fetched == source["src"], f"realised source {fetched} is not the variant's source {source['src']}")
    tarball = Path(fetched)
    require(tarball.is_file(), f"pinned source {tarball} is not in the store")
    require(sha256(tarball) == release_sha256, "pinned source checksum mismatch")
    checks.append("pinned-source")
    mark = time.monotonic()  # inspection

    info = json.loads((path / "share/haproxy/build.json").read_text())
    expected = dict(schema_version=1, backend=backend, version=VERSION, release_sha256=release_sha256,
                    backendLibs=identity["backendLibs"], custom_dpdk=identity["custom_dpdk"],
                    known_deviations=identity["known_deviations"])
    require(info == expected, f"installed build.json mismatch: {info}")
    checks.append("build-json")

    binary = executable.read_bytes()
    haproxy_version, haproxy_date = release_version(tarball, VERSION)
    require(haproxy_version.encode() + b"\0" in binary, f"binary does not embed HAProxy {haproxy_version}")
    require(haproxy_date.encode() + b"\0" in binary, f"binary does not embed the release date {haproxy_date}")
    checks.append("embedded-version")

    defined = symbols(executable, deadline, "--defined-only")
    imported = symbols(executable, deadline, "--dynamic", "--undefined-only")
    missing = [s for s in SOCKET_MUX_SYMBOLS if s not in defined]
    require(not missing, f"not the socket-mux build, missing {missing}")
    missing = [s.decode(errors="replace") for s in SOCKET_MUX_STRINGS if s not in binary]
    require(not missing, f"not the socket-mux build, missing strings {missing}")
    defines = set(re.findall(rb"-DUSE_SOCKET_MUX -DUSE_([A-Z]+) -DSOCKET_MUX_USE_NOTIFICATION", binary))
    require(defines == {backend.upper().encode()}, f"compiled for backends {sorted(defines)}")
    checks.append("socket-mux-build")

    libraries = elf(executable, deadline)
    evidence = check_link(backend, identity, defined, imported, libraries, deadline)
    checks.append("backend-link")
    dpdk = Path(identity["custom_dpdk"]).resolve()
    require((dpdk / "lib/pkgconfig/libdpdk.pc").is_file() or
            (dpdk / "lib64/pkgconfig/libdpdk.pc").is_file(), "missing matching DPDK root")
    for name, library in libraries.items():
        require(not name.startswith("librte_") or library.is_relative_to(dpdk),
                f"{name} resolves to {library}, outside custom_dpdk")
    checks.append("dependencies")
    notes = run(["readelf", "--notes", str(executable)], deadline, 60)
    build_id = re.search(r"Build ID: ([0-9a-f]+)", notes)
    executable_sha256 = sha256(executable)
    durations["inspect"] = round(time.monotonic() - mark, 1)

    reproducible = None
    if rebuild:
        # Only this HAProxy derivation is built again, its dependencies come
        # from the store; Nix fails if the new output differs from the old one.
        mark = time.monotonic()
        again, output = nix_build(attribute, deadline, build_timeout, "--rebuild")
        require(again["drvPath"] == identity["drvPath"] and output == identity["output"],
                "rebuild produced another derivation or output")
        require("startTime" in again and "stopTime" in again, "nix did not rebuild the derivation")
        durations["rebuild"] = round(time.monotonic() - mark, 1)
        reproducible = True
        checks.append("reproducible")

    durations["total"] = round(time.monotonic() - started, 1)
    identity = dict(identity)
    identity.update(status="passed", attribute=attribute, executable=str(executable),
                    executable_sha256=executable_sha256,
                    elf_build_id=build_id.group(1) if build_id else None,
                    version=VERSION, haproxy_version=haproxy_version, release_sha256=release_sha256,
                    link=evidence, reproducible=reproducible, checks=checks, durations=durations)
    return identity


def failure_record(backend, error, progress, seconds):
    """A failed backend's record: its error, and what build() had established
    (identity, checks passed, durations)."""
    record = {"backend": backend, "status": "failed", "error": str(error)}
    record.update({key: value for key, value in progress.get("identity", {}).items() if key != "backend"})
    if "attribute" in progress:
        record["attribute"] = progress["attribute"]
    record["checks"] = list(progress.get("checks", []))
    record["durations"] = dict(progress.get("durations", {}), total=round(seconds, 1))
    return record


def rejected(backend, deadline):
    # make must throw before producing any derivation
    command = NIX + ["eval", "--json", ".#benchmarks.haproxy.make",
                     "--apply", f'make: (make {{ backend = "{backend}"; }}).drvPath']
    remaining = min(120, deadline - time.monotonic())
    require(remaining > 0, "matrix deadline exceeded")
    result = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, timeout=remaining)
    message = f"'{backend}' is an unsupported HAProxy backend"
    require(result.returncode != 0, f"make {{ backend = \"{backend}\"; }} evaluates")
    require(message in result.stderr, f"make {{ backend = \"{backend}\"; }} fails without the unsupported error")
    return {"backend": backend, "status": "rejected", "error": message}


def positive(value):
    parsed = int(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return parsed


def backend_name(value):
    if value in BACKENDS:
        return value
    reason = "is never offered as a HAProxy proxy backend" if value in UNSUPPORTED else "is not a HAProxy backend"
    raise argparse.ArgumentTypeError(f"'{value}' {reason} (supported: {', '.join(BACKENDS)})")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--all", action="store_true")
    selection.add_argument("--backend", type=backend_name, action="append", metavar="BACKEND",
                           help="one of " + ", ".join(BACKENDS) + "; repeatable")
    parser.add_argument("--skip-rebuild", action="store_true",
                        help="quick local use: skip only the reproducibility rebuild")
    parser.add_argument("--output", type=Path, help="also save the JSON result (Git-ignored path)")
    parser.add_argument("--build-timeout", type=positive, default=2700, help="seconds per nix build")
    parser.add_argument("--timeout", type=positive, default=10800, help="seconds for the entire matrix")
    args = parser.parse_args()
    if args.output:
        target = args.output.resolve()
        # Artifacts belong in an ignored location, never in the source snapshot.
        if not target.is_relative_to(ROOT) or subprocess.run(
                ["git", "check-ignore", "--quiet", str(target)], cwd=ROOT).returncode != 0:
            parser.error(f"--output {args.output} must be a Git-ignored path inside this worktree")
    started = time.monotonic()
    deadline = started + args.timeout
    backends = BACKENDS if args.all else tuple(dict.fromkeys(args.backend))
    rejections = []
    for backend in UNSUPPORTED + ("unknown",):
        try:
            rejections.append(rejected(backend, deadline))
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            rejections.append({"backend": backend, "status": "failed", "error": str(error)})
            print(f"FAIL {backend}: {error}", file=sys.stderr, flush=True)
    records = []
    for backend in backends:
        print(f"Building HAProxy backend={backend}", file=sys.stderr, flush=True)
        started_backend = time.monotonic()
        progress = {}
        try:
            record = build(backend, deadline, args.build_timeout, rebuild=not args.skip_rebuild, progress=progress)
            print(f"PASS {backend}: {record['executable']}", file=sys.stderr, flush=True)
        except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, subprocess.SubprocessError) as error:
            record = failure_record(backend, error, progress, time.monotonic() - started_backend)
            print(f"FAIL {backend}: {error}", file=sys.stderr, flush=True)
        records.append(record)
        print(json.dumps(record, separators=(",", ":")), flush=True)
    report = {"schema_version": 1, "rebuild": not args.skip_rebuild, "rejections": rejections, "builds": records,
              "duration_seconds": round(time.monotonic() - started, 1),
              "passed": len(records) == len(backends) and all(r["status"] == "passed" for r in records)
              and all(r["status"] == "rejected" for r in rejections)}
    summary = {key: report[key] for key in ("schema_version", "rebuild", "duration_seconds", "passed")}
    summary["rejected"] = [r["backend"] for r in rejections if r["status"] == "rejected"]
    print(json.dumps(summary, separators=(",", ":")), flush=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
