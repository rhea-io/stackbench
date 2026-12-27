"""Masstree's mtd in a cell."""
from dataclasses import dataclass
from pathlib import Path
import re

import masstree_server
from parts import App, counter
from stacks import require


def anon_huge_pages(pid):
    program = Path(f"/proc/{int(pid)}/exe").readlink()
    require(program.name == masstree_server.NAME, f"process {pid} is {program}, not {masstree_server.NAME}")
    return int(re.search(r"^AnonHugePages: +([0-9]+) kB$", Path(f"/proc/{pid}/smaps_rollup").read_text(), re.M)[1])


@dataclass(kw_only=True)
class Masstree(App):
    logging: bool

    name, stop, listen_backlog = masstree_server.NAME, masstree_server.STOP, masstree_server.LISTEN_BACKLOG
    buffers = 64 << 10

    def host(self, root):
        # Its pools madvise() huge pages (kvthread.cc); "defrag" is whether the kernel frees one for them at once.
        path = root / "sys/kernel/mm/transparent_hugepage"
        modes = {f"{path.name}_{name}": re.search(r"\[(.+)\]", (path / name).read_text())[1]
                 for name in ("enabled", "defrag")}
        require(modes["transparent_hugepage_enabled"] != "never", f"mtd needs huge pages; {path}/enabled says never")
        return modes, dict(anon_huge_pages=counter("anon_huge_pages", anon_huge_pages))

    def command(self, variant, given, owners, native_args, cores):
        return masstree_server.argv(variant, owners, self.port, native_args, cores, logging=self.logging)


APP = Masstree
