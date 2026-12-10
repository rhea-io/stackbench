#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--go", default="go")
    parser.add_argument("--patch", default="patch")
    args = parser.parse_args()
    manifest = json.loads((Path(__file__).resolve().parents[2] / "source-provenance.json").read_text())
    source = args.source.resolve()
    if args.output.exists():
        parser.error("output must not exist")
    for name, sha256 in manifest["generation"]["inputs_sha256"].items():
        if digest(source / name) != sha256:
            raise ValueError("pinned generator input differs: " + name)
    env = dict(os.environ, GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "source"
        work.mkdir()
        for name in manifest["generation"]["inputs_sha256"]:
            target = work / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / name, target)
        for command in manifest["generation"]["tool_build_commands"]:
            subprocess.run([args.go, *command], cwd=work, env=env, check=True)
        for command in manifest["generation"]["commands"]:
            subprocess.run([str(work / command["tool"]), *command["argv"]], cwd=work, env=env, check=True)
        for name, record in manifest["upstream_files"].items():
            if digest(work / name) != record.get("upstream_sha256", record["sha256"]):
                raise ValueError("regenerated source differs: " + name)
        for record in manifest["patches"]:
            patch = Path(__file__).resolve().parent / record["file"]
            subprocess.run([args.patch, "-p1", "--forward", "--no-backup-if-mismatch", "-i", str(patch)], cwd=work, check=True)
        for name, record in manifest["upstream_files"].items():
            if digest(work / name) != record["sha256"]:
                raise ValueError("patched source differs: " + name)
        args.output.mkdir(parents=True)
        for name in manifest["upstream_files"]:
            target = args.output / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(work / name, target)


if __name__ == "__main__":
    main()
