"""Demikernel's catnip in a cell: EAL and the one owner live in the application, which finds the stack's configuration
through its environment. EAL's --file-prefix is the name of the cell's directory, so its files carry that. It counts no
retransmitted segments."""
import glob
import json
from pathlib import Path

from parts import EalStack, written


class Demikernel(EalStack):
    def eal_argv(self, native):
        # catnip.yaml's `eal_init: [...]`, a list JSON reads too
        line, = (line for line in written(native, "catnip.yaml").splitlines() if "eal_init:" in line)
        return json.loads(line.partition("eal_init:")[2])

    def file_prefix(self, given):
        return glob.escape(Path(given["dir"]).name)


STACK = Demikernel()
