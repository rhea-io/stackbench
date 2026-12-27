"""Demikernel's catnip in a cell: EAL and the one owner live in the application, which finds the stack's configuration
through its environment. EAL's --file-prefix is the name of the cell's directory, so its files carry that. It counts no
retransmitted segments.

A connection of the small applications has 64 KiB each way. SPDK's 32 MiB don't reach it: it runs with the authors'
window of 65,535 bytes and their limit of 1,024 waiting segments to send (native.catnip_sizes()).
"""
import json
from pathlib import Path

from parts import EalStack, written


class Demikernel(EalStack):
    def server(self, given):
        # the library asks for it instead of reading it from the port, which still is the kernel's here
        address = given["root"] / "sys/class/net" / given["nic"]["interface"] / "address"
        return dict(mac=address.read_text().strip())

    def eal_argv(self, native):
        # catnip.yaml's `eal_init: [...]`, a list JSON reads too
        line, = (line for line in written(native, "catnip.yaml").splitlines() if "eal_init:" in line)
        return json.loads(line.partition("eal_init:")[2])

    def file_prefix(self, given):
        return Path(given["dir"]).name


STACK = Demikernel()
