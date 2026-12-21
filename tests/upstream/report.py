#!/usr/bin/env python3
"""The upstream report of one vendored component (tests/upstream/default.nix).

    report.py NAME SOURCES VENDORED

SOURCES is a JSON list of the component's upstream.json sources, each with `tree`, its fetched
upstream, and `include` null when upstream.json has none; VENDORED is the component's directory as
the flake has it (git-tracked files only). Per source, it compares the upstream files `include`
keeps and `exclude` does not drop with the files under the source's `dir`, leaving out the dirs of
the component's other sources, and writes to stdout the files added (ours), removed and modified,
with the lines `diff -u -w` adds and removes, the count of files that differ only in whitespace,
and that diff in full. Symlinks compare as links, never followed. It reports and never judges.

A glob matches an upstream path whole, as Python 3.13's PurePath.full_match: `*`, `?` and `[...]`
stay within one path component, a `**` component spans zero or more of them (`doc/**` is all of
doc/, `**/*.md` every .md file).
"""
import filecmp
import fnmatch
import json
import os
import subprocess
import sys


def matches(glob, parts):
    """Whether `glob` matches the path of components `parts`."""
    pattern = glob.split("/")

    def match(g, p):
        if g == len(pattern):
            return p == len(parts)
        if pattern[g] == "**":
            return any(match(g + 1, q) for q in range(p, len(parts) + 1))
        return p < len(parts) and fnmatch.fnmatchcase(parts[p], pattern[g]) and match(g + 1, p + 1)

    return match(0, 0)


def listing(root, skip):
    """{path: (kind, link target)} of the regular files and symlinks under `root`, relative to it;
    symlinks are not followed and the directories in `skip` are not entered."""
    found = {}

    def walk(rel):
        with os.scandir(os.path.join(root, rel)) as entries:
            for entry in entries:
                path = os.path.join(rel, entry.name)
                if entry.is_symlink():
                    found[path] = ("symlink", os.readlink(entry.path))
                elif entry.is_dir():
                    if path not in skip:
                        walk(path)
                else:
                    found[path] = ("file", None)

    walk("")
    return found


def describe(entry):
    kind, target = entry
    return f"symlink to {target}" if kind == "symlink" else "regular file"


def compare(source, vendored, skip):
    """The section of one source: (summary counts, report text)."""
    upstream = {
        path: entry
        for path, entry in listing(source["tree"], set()).items()
        if (source["include"] is None or any(matches(g, path.split("/")) for g in source["include"]))
        and not any(matches(g, path.split("/")) for g in source["exclude"])
    }
    ours = listing(os.path.join(vendored, source["dir"]), skip)
    added = sorted(ours.keys() - upstream.keys())
    removed = sorted(upstream.keys() - ours.keys())
    modified, whitespace, identical, diffs = [], 0, 0, []
    plus = minus = 0
    for path in sorted(upstream.keys() & ours.keys()):
        a, b = os.path.join(source["tree"], path), os.path.join(vendored, source["dir"], path)
        if upstream[path] == ours[path] and (upstream[path][0] == "symlink" or filecmp.cmp(a, b, shallow=False)):
            identical += 1
            continue
        if "symlink" in (upstream[path][0], ours[path][0]):
            modified.append(f"  link  {path}")
            diffs.append(os.fsencode(f"--- a/{path}\n+++ b/{path}\n- {describe(upstream[path])}\n+ {describe(ours[path])}\n"))
            continue
        run = subprocess.run(["diff", "-u", "-w", "--label", f"a/{path}", "--label", f"b/{path}", a, b], capture_output=True)
        if run.returncode not in (0, 1):
            sys.exit(f"diff {a} {b}: {run.stderr.decode(errors='replace')}")
        if run.returncode == 0:
            whitespace += 1
        elif run.stdout.startswith(b"Binary files "):
            modified.append(f"  binary  {path}")
            diffs.append(run.stdout)
        else:
            lines = run.stdout.split(b"\n")[2:]
            p = sum(line.startswith(b"+") for line in lines)
            m = sum(line.startswith(b"-") for line in lines)
            plus, minus = plus + p, minus + m
            modified.append(f"  +{p} -{m}  {path}")
            diffs.append(run.stdout)
    counts = f"A {len(added)} M {len(modified)} D {len(removed)}, +{plus} -{minus}, whitespace-only {whitespace}"
    text = [
        f"== {source['dir']}: {source['url']} @ {source['rev']}",
        f"include: {' '.join(source['include']) if source['include'] is not None else '(everything)'}",
        f"exclude: {' '.join(source['exclude']) or '(nothing)'}",
        f"upstream files {len(upstream)}, vendored files {len(ours)}, identical {identical}",
        "",
        f"added (ours): {len(added)}",
        *(f"  {path}" for path in added),
        f"removed: {len(removed)}",
        *(f"  {path}" for path in removed),
        f"modified: {len(modified)} (+{plus} -{minus})",
        *modified,
        f"whitespace-only: {whitespace}",
        "",
        "diff -u -w:",
        "",
    ]
    return counts, os.fsencode("\n".join(text)) + b"".join(diffs)


def main():
    name, sources_file, vendored = sys.argv[1:]
    with open(sources_file) as f:
        sources = json.load(f)
    dirs = [source["dir"] for source in sources]
    summary, sections = [], []
    for source in sources:
        prefix = "" if source["dir"] == "." else source["dir"] + "/"
        skip = {d[len(prefix):] for d in dirs if d != source["dir"] and d.startswith(prefix)}
        counts, text = compare(source, vendored, skip)
        summary.append(f"{name} {source['dir']}: {counts}\n".encode())
        sections.append(text)
    sys.stdout.buffer.write(b"".join(summary) + b"\n" + b"\n".join(sections))


if __name__ == "__main__":
    main()
