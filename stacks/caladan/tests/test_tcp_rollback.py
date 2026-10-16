#!/usr/bin/env python3
"""Pinned rollback parity, allowing only the writev correctness restoration."""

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
    # Only ACK readiness differs from the pinned buffered-POLLIN source.
    assert current(path) == buffered.replace(guarded_ack, ack), path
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
    print("PASS: rollback parity plus writev fixes, buffered POLLIN and unchanged poll rearming")


if __name__ == "__main__":
    test_rollback_parity()
