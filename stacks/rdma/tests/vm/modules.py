# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
"""modules.py MODULES OUT MODULE...: unpacks kernel modules of MODULES (a lib/modules/<version>) and what
they depend on into OUT as <name>.ko, and writes the order to load them in to OUT/order. A module the
kernel lacks is an error."""
import lzma
from pathlib import Path
import sys


def name(path):
    return Path(path).name.split(".ko")[0].replace("-", "_")


def main(modules, out, *wanted):
    modules, out = Path(modules), Path(out)
    needs = {path: rest.split() for path, rest in
             (line.split(":") for line in (modules / "modules.dep").read_text().splitlines())}
    paths = {name(path): path for path in needs}
    order = []

    def add(path):
        if path not in order:
            for need in reversed(needs[path]):
                add(need)
            order.append(path)

    for module in wanted:
        add(paths[module])
    for path in order:
        data = (modules / path).read_bytes()
        (out / f"{name(path)}.ko").write_bytes(lzma.decompress(data) if path.endswith(".xz") else data)
    (out / "order").write_text("".join(f"{name(path)}\n" for path in order))


main(*sys.argv[1:])
