"""The kernel's stack in a cell: nothing to configure or load; the application binds its own threads."""
from parts import Stack


class Linux(Stack):
    app_pins = True

    def host(self, given, native):
        return dict(nic="kernel")


STACK = Linux()
