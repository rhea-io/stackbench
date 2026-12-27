#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
import re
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
        version = subprocess.check_output([args.go, "env", "GOVERSION"], cwd=work, env=env, text=True).strip()
        if version != manifest["generation"]["go_version"]:
            raise ValueError("unexpected Go version: " + version)
        # Bazel's nogo_facts_render takes these constants and field offsets
        # from the runtime. The standalone compiler emits them in go_asm.h.
        for arch in ("arm64", "amd64"):
            subprocess.run([args.go, "build", "-a", "-work", "runtime"], cwd=work,
                           env=dict(env, GOARCH=arch, GOOS="linux", CGO_ENABLED="0", GOTMPDIR=tmp), check=True)
            header = next(p.read_text() for p in Path(tmp).glob("go-build*/b*/go_asm.h")
                          if "#define g_goid " in p.read_text())
            values = dict(re.findall(r"^#define (\w+) ([0-9]+)$", header, re.M))
            for template in work.glob(f"pkg/*/*_{arch}.tmpl.s"):
                text = re.sub(r'{{ Offset \(Import "runtime"\) "(\w+)\.(\w+)" }}',
                              lambda match: values[match[1] + "_" + match[2]], template.read_text())
                template.with_name(template.name.replace(".tmpl.", ".")).write_text(text)
            for directory in Path(tmp).glob("go-build*"):
                shutil.rmtree(directory)
        for template in work.glob("pkg/sync/*.tmpl.go"):
            text = re.sub(r'/\*->\*/ 0xff /\*<- {{ Constant \(Import "runtime"\) "(\w+)" }} \*/',
                          lambda match: values["const_" + match[1]], template.read_text())
            template.with_name(template.name.replace(".tmpl.", ".")).write_text(text)
        shutil.copyfile(work / "pkg/sync/runtime_spinning.tmpl.s", work / "pkg/sync/runtime_spinning.s")
        for command in manifest["generation"]["tool_build_commands"]:
            subprocess.run([args.go, *command], cwd=work, env=env, check=True)
        for command in manifest["generation"]["commands"]:
            subprocess.run([str(work / command["tool"]), *command["argv"]], cwd=work, env=env, check=True)
        for name, record in manifest["upstream_files"].items():
            if record["origin"] == "local":
                shutil.copyfile(Path(__file__).resolve().parents[1] / name, work / name)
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
