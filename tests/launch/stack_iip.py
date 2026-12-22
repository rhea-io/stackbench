"""iip in a cell: EAL and the engines live in the application, one lcore and one engine per owner. It counts no
retransmitted segments."""
from parts import EalStack


class Iip(EalStack):
    def eal_argv(self, native):
        # iip's own options follow EAL's, among them an -a of its own: the port's address
        return native.args[:native.args.index("--")]


STACK = Iip()
