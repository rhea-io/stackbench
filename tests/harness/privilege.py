"""The privilege split.

The unprivileged phase evaluates, builds and plans, writes a manifest into its
run directory and re-executes run.py under `sudo -n` with --execute-manifest.
The privileged phase accepts only a manifest of a known kind, written by the
invoking user into its own run directory and not yet expired, whose recorded
sha256 of the harness sources under tests/ and launch/ still match the files, and executes
nothing else. Files it creates are handed back to the invoking user.
"""
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import time

from .process import defer_cancellation, require

SCHEMA = "stackbench-tests-manifest-v1"
MANIFEST = "manifest.json"
FORWARDED = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
TESTS = Path(__file__).resolve().parents[1]


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for chunk in iter(lambda: source.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def source_digests(root=TESTS):
    """sha256 of every Python file under tests/ and launch/ (the self-tests excepted): what
    the privileged phase imports, and the plugins' and guest code it delivers."""
    root = Path(root)
    files = [p for tree in (root, root.parent / "launch") for p in tree.rglob("*.py")
             if not {"selftest", "__pycache__"} & set(p.relative_to(tree).parts)]
    return {os.path.relpath(p, root): sha256(p) for p in sorted(files)}


def verify_sources(recorded, root=TESTS):
    current = source_digests(root)
    require(isinstance(recorded, dict) and recorded, "manifest records no harness sources")
    changed = sorted(name for name in set(recorded) | set(current) if recorded.get(name) != current.get(name))
    require(not changed, "harness sources changed since planning: " + ", ".join(changed))


def write_manifest(run_dir, kind, body, timeout, uid, gid, now=time.time, root=TESTS):
    run_dir = Path(run_dir)
    manifest = dict(schema=SCHEMA, kind=kind, run_dir=str(run_dir), owner=dict(uid=uid, gid=gid),
                    timeout=timeout, expires=now() + timeout, sources=source_digests(root), **body)
    path = run_dir / MANIFEST
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as sink:
        json.dump(manifest, sink, indent=2)
        sink.write("\n")
    return path


def invoking_user(environ=os.environ):
    require("SUDO_UID" in environ and "SUDO_GID" in environ, "the privileged phase runs only under sudo")
    return int(environ["SUDO_UID"]), int(environ["SUDO_GID"])


def owned_by(path, uid, what):
    info = os.lstat(path)
    require(info.st_uid == uid, f"{what} {path} is not owned by the invoking user")
    require(not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH), f"{what} {path} is writable by others")
    return info


def load_manifest(path, kinds, uid, now=time.time, root=TESTS):
    path = Path(path)
    require(path.is_absolute() and path.name == MANIFEST and Path(os.path.realpath(path)) == path,
            f"manifest path must be a canonical .../{MANIFEST}: {path}")
    require(stat.S_ISREG(owned_by(path, uid, "manifest").st_mode), "manifest is not a regular file")
    owned_by(path.parent, uid, "run directory")
    manifest = json.loads(path.read_text())
    require(isinstance(manifest, dict) and manifest.get("schema") == SCHEMA, "unknown manifest schema")
    require(manifest.get("kind") in kinds, f"unknown manifest kind {manifest.get('kind')!r}")
    require(manifest.get("run_dir") == str(path.parent), "manifest belongs to another run directory")
    require(manifest.get("owner", {}).get("uid") == uid, "manifest was written for another user")
    require(now() < manifest.get("expires", 0), "manifest expired")
    verify_sources(manifest.get("sources"), root)
    return manifest


def reexec_argv(script, manifest):
    # sudo's secure PATH resolves the host's python3; -I keeps the user's environment out.
    return ["sudo", "-n", "--", "python3", "-I", "-B", str(script), "--execute-manifest", str(manifest)]


def wait_host(argv, timeout, cwd=None, popen=subprocess.Popen):
    """Run the privileged phase, forwarding cancellation signals; non-zero if any arrived."""
    proc = None
    pending = []

    def forward(sig, _):
        pending.append(sig)
        if proc is not None and proc.poll() is None:
            proc.send_signal(sig)

    handlers = {sig: signal.getsignal(sig) for sig in FORWARDED}
    try:
        for sig in FORWARDED:
            signal.signal(sig, forward)
        with defer_cancellation():
            proc = popen(argv, cwd=cwd)
        try:
            code = proc.wait(timeout=timeout)
            return 1 if pending else code
        except BaseException:
            with defer_cancellation():
                if proc.poll() is None:
                    proc.terminate()
                # The privileged phase needs time to stop QEMU and unmount.
                proc.wait(timeout=180)
            raise
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)


def hand_back(roots, uid, gid):
    """Give the invoking user what the privileged phase created under roots."""
    for root in roots:
        root = Path(root)
        if not root.exists():
            continue
        for path in [root, *root.rglob("*")]:
            if os.lstat(path).st_uid == 0:
                os.chown(path, uid, gid, follow_symlinks=False)
