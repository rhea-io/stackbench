#!/usr/bin/env python3
"""Pinned rollback parity, allowing only the writev correctness restoration,
the approved close-after-FIN fixes (no window update after the peer's FIN,
a RST in TIME_WAIT keeps received data, a read shuts the receive side only
once the FIN's segment is read in full) and the approved close in SYN_RECEIVED
(the FIN waits for the handshake's ACK, no RST)."""

from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[3]
BASELINE = "19862ae2d7bb4318606c7de4a6fcc30477520b25"
BUFFERED_POLLIN = "47389a7648898838c17b300512dbd6ae6ddf6713"
BEFORE = "bce0a8d77fc0a4afd33cb2e08c5815f32d2389a0"
NET = "stacks/caladan/runtime/net/"


def pinned(commit, path):
    return subprocess.check_output(
        ["git", "show", f"{commit}:{path}"], cwd=ROOT
    ).decode()


def current(path):
    return (ROOT / path).read_text()


# The approved close-after-FIN fixes, each exactly once.
WINDOW_UPDATE = (
    "\tc->pcb.rcv_wnd += readlen;\n"
    "\tif (wraps_gte(c->pcb.rcv_nxt + c->pcb.rcv_wnd,\n"
    "\t              c->tx_last_ack + c->tx_last_win + c->winmax / 4)) {\n",
    "\tc->pcb.rcv_wnd += readlen;\n"
    "\t/* Once the peer's FIN is in (CLOSE_WAIT and later states), it sends\n"
    "\t * nothing more, and a peer that has closed answers a window update\n"
    "\t * with a RST. Linux sends none after RCV_SHUTDOWN either. */\n"
    "\tif (wraps_gte(c->pcb.rcv_nxt + c->pcb.rcv_wnd,\n"
    "\t              c->tx_last_ack + c->tx_last_win + c->winmax / 4) &&\n"
    "\t    c->pcb.state < TCP_STATE_CLOSE_WAIT) {\n",
)
TIME_WAIT_RST = (
    "\t/* step 2 - RST */\n"
    "\tif (unlikely((m->flags & TCP_RST) > 0)) {\n",
    "\t/* step 2 - RST */\n"
    "\tif (unlikely((m->flags & TCP_RST) > 0)) {\n"
    "\t\t/* Both directions are done: end the connection as the TIME_WAIT\n"
    "\t\t * timeout does, keeping received data readable and no error. */\n"
    "\t\tif (c->pcb.state == TCP_STATE_TIME_WAIT) {\n"
    "\t\t\ttcp_conn_set_state(c, TCP_STATE_CLOSED);\n"
    "\t\t\ttcp_conn_put(c); /* safe because RCU + preempt is disabled */\n"
    "\t\t\tgoto done;\n"
    "\t\t}\n",
)
# tcp_read_wait()'s FIN check moves below its partial-read branch.
FIN_CHECK = (
    "\t\tif (unlikely((m->flags & TCP_FIN) > 0)) {\n"
    "\t\t\ttcp_conn_shutdown_rx(c);\n"
    "\t\t\tif (mbuf_length(m) == 0)\n"
    "\t\t\t\tbreak;\n"
    "\t\t}\n\n"
)
PARTIAL_READ = (
    "\t\tif (len - readlen < mbuf_length(m)) {\n"
    "\t\t\tc->rx_exclusive = true;\n"
    "\t\t\t*mout = m;\n"
    "\t\t\treadlen = len;\n"
    "\t\t\tbreak;\n"
    "\t\t}\n\n"
)
FIN_READ = (
    FIN_CHECK + PARTIAL_READ,
    PARTIAL_READ
    + "\t\t/* End the stream only once the FIN's segment is read in full:\n"
    "\t\t * a read ending inside its data leaves the rest to the next. */\n"
    + FIN_CHECK,
)
# A close in SYN_RECEIVED: tcp_conn_shutdown_tx() only marks it, and
# __tcp_rx_conn() sends the FIN with the handshake's ACK.
SYN_RECEIVED_CLOSE = (
    "\tif (unlikely(c->pcb.state < TCP_STATE_ESTABLISHED)) {\n"
    "\t\ttcp_conn_fail(c, ECONNABORTED);\n"
    "\t\ttcp_tx_raw_rst(c->e.laddr, c->e.raddr, c->pcb.snd_nxt);\n"
    "\t\treturn 0;\n"
    "\t}\n",
    "\tif (unlikely(c->pcb.state == TCP_STATE_SYN_SENT)) {\n"
    "\t\ttcp_conn_fail(c, ECONNABORTED);\n"
    "\t\ttcp_tx_raw_rst(c->e.laddr, c->e.raddr, c->pcb.snd_nxt);\n"
    "\t\treturn 0;\n"
    "\t}\n\n"
    "\t/* RFC 9293 3.10.4: a close in SYN_RECEIVED may wait for ESTABLISHED.\n"
    "\t * __tcp_rx_conn() sends the FIN when the peer acknowledges our SYN. */\n"
    "\tif (unlikely(c->pcb.state == TCP_STATE_SYN_RECEIVED))\n"
    "\t\tgoto closed;\n",
)
CLOSED_LABEL = (
    "\telse\n\t\tWARN();\n\n\tpoll_set(&c->poll_src, POLLHUP);\n",
    "\telse\n\t\tWARN();\n\nclosed:\n\tpoll_set(&c->poll_src, POLLHUP);\n",
)
SYN_RECEIVED_FIN = (
    "\t\tc->pcb.snd_wnd = win;\n"
    "\t\tc->pcb.snd_wl1 = seq;\n"
    "\t\tc->pcb.snd_wl2 = ack;\n"
    "\t\ttcp_conn_set_state(c, TCP_STATE_ESTABLISHED);\n",
    "\t\t/* tcp_retransmit() owns the txq while it resends our SYN|ACK: feign\n"
    "\t\t * packet loss, the peer acknowledges that SYN|ACK again */\n"
    "\t\tif (unlikely(c->tx_closed && c->tx_exclusive))\n"
    "\t\t\tgoto done;\n"
    "\t\tc->pcb.snd_wnd = win;\n"
    "\t\tc->pcb.snd_wl1 = seq;\n"
    "\t\tc->pcb.snd_wl2 = ack;\n"
    "\t\tif (unlikely(c->tx_closed)) {\n"
    "\t\t\t/* closed during the handshake: send the FIN it held back */\n"
    "\t\t\tret = tcp_tx_ctl(c, TCP_FIN | TCP_ACK, NULL);\n"
    "\t\t\tif (unlikely(ret)) {\n"
    "\t\t\t\ttcp_conn_fail(c, ret);\n"
    "\t\t\t\tgoto done;\n"
    "\t\t\t}\n"
    "\t\t\tsnd_nxt = c->pcb.snd_nxt;\n"
    "\t\t\ttcp_conn_set_state(c, TCP_STATE_FIN_WAIT1);\n"
    "\t\t} else {\n"
    "\t\t\ttcp_conn_set_state(c, TCP_STATE_ESTABLISHED);\n"
    "\t\t}\n",
)


def approved(source, fix):
    assert source.count(fix[0]) == 1
    return source.replace(fix[0], fix[1])


def writev_function(source):
    start = source.index("ssize_t tcp_writev2(")
    return source[start:source.index("\n}\n", start) + 3]


def test_rollback_parity():
    path = NET + "tcp.c"
    baseline = pinned(BASELINE, path)
    # Permit only HEAD's bounded writev fix, not its readiness redesign.
    expected = baseline.replace(
        writev_function(baseline), writev_function(pinned(BEFORE, path)), 1
    )
    for fix in (WINDOW_UPDATE, FIN_READ, SYN_RECEIVED_CLOSE, CLOSED_LABEL):
        expected = approved(expected, fix)
    assert current(path) == expected, path
    assert current(NET + "tcp.h") == pinned(BASELINE, NET + "tcp.h")

    path = NET + "tcp_in.c"
    ack = (
        "\tif (snd_was_full && !tcp_is_snd_full(c)) {\n"
        "\t\tpoll_set(&c->poll_src, POLLOUT);\n"
    )
    guarded_ack = ack.replace(
        "\t\tpoll_set", "\t\tif (tcp_can_write(c))\n\t\t\tpoll_set"
    )
    buffered = pinned(BUFFERED_POLLIN, path)
    assert pinned(BASELINE, path).count(ack) == 1
    assert buffered.count(guarded_ack) == 1
    # Only ACK readiness, the TIME_WAIT RST and the FIN after a close in
    # SYN_RECEIVED differ from the pinned buffered-POLLIN source.
    expected = approved(buffered.replace(guarded_ack, ack), TIME_WAIT_RST)
    expected = approved(expected, SYN_RECEIVED_FIN)
    assert current(path) == expected, path
    assert (
        "\tlist_add_tail(&c->rxq, &m->link);\n"
        "\t/* Read readiness follows buffered bytes, not blocking-reader batching. */\n"
        "\tpoll_set(&c->poll_src, POLLIN);\n"
    ) in current(path)
    assert (
        "\t\trx_th = waitq_signal(&c->rx_wq, &c->lock);\n\t\t}\n"
        "\t\tif (!list_empty(&c->rxq))\n"
        "\t\t\tpoll_set(&c->poll_src, POLLIN);\n"
    ) in current(path)

    path = "stacks/caladan/runtime/poll.c"
    assert current(path) == pinned(BEFORE, path), path
    assert (
        "\t\tt = list_pop(&w->triggered, poll_trigger_t, link);\n"
        "\t\tif (t) {\n\t\t\tt->triggered = false;\n"
    ) in current(path)
    print("PASS: rollback parity plus writev fixes, buffered POLLIN, close-after-FIN fixes, "
          "the close in SYN_RECEIVED and unchanged poll rearming")


if __name__ == "__main__":
    test_rollback_parity()
