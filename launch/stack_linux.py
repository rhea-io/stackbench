"""The kernel's stack in a cell: nothing to load; the application binds its own threads. The port's rings are the
driver's own: mlx5's 1,024 frames to receive into and 1,024 blocks of 64 bytes to send from, of which an aggregate of
64 KiB, 45 frames of 1,500 bytes or 7 of 9,000, takes at most 6 (6.12 mlx5/core/en.h MLX5E_PARAMS_DEFAULT_LOG_RQ_SIZE
and _SQ_SIZE)."""
from stacks.native import KERNEL_BUFFERS

from parts import Stack


class Linux(Stack):
    app_pins = True

    def host(self, given, native):
        # An application that asks for buffers (SO_RCVBUF, SO_SNDBUF) gets no more than these limits, and no autotuning
        # then: tcp_rmem and tcp_wmem count no longer. The kernel doubles what it grants (net/core/sock.c
        # __sock_set_rcvbuf()): half of a receive buffer is window, more once the frames' overhead is measured
        # (tcp_input.c tcp_measure_rcv_mss()), and all of a send buffer but its packets' heads holds data.
        files = {} if given["buffers"] is None else {f"/{KERNEL_BUFFERS[name]}": str(given["buffers"])
                                                     for name in ("rmem_max", "wmem_max")}
        return dict(nic="kernel") | (dict(files=files) if files else {})


STACK = Linux()
