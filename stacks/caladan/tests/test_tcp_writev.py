#!/usr/bin/env python3
"""Compile the actual tcp_writev2 with a deterministic sender; no NIC required."""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile

from test_tcp_rollback import NET, current, writev_function


STUBS = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/uio.h>
#define MIN(a, b) ((a) < (b) ? (a) : (b))
typedef struct { bool tx_pending; } tcpconn_t;
static size_t window, accepted, requested[8];
static int waits, finishes, sends, flushes, wait_error, flush_error;
static ssize_t replies[8];
static bool leave_pending;
static char bytes[64];

static int tcp_write_wait(tcpconn_t *c, size_t *winlen, bool nonblocking,
                          size_t min_winlen)
{
    (void)c;
    (void)nonblocking;
    assert(min_winlen == 0);
    waits++;
    *winlen = window;
    return wait_error;
}

static ssize_t tcp_tx_send(tcpconn_t *c, const void *buf, size_t len, bool push)
{
    if (push) {
        assert(len == 0 && c->tx_pending);
        assert(*(const char *)buf == '\0');
        flushes++;
        c->tx_pending = false;
        return flush_error;
    }
    assert(len > 0 && sends < 8);
    requested[sends] = len;
    ssize_t ret = replies[sends++];
    if (ret > 0) {
        assert((size_t)ret <= len && accepted + ret <= sizeof(bytes));
        memcpy(bytes + accepted, buf, ret);
        accepted += ret;
        c->tx_pending = leave_pending;
    }
    return ret;
}

static void tcp_write_finish(tcpconn_t *c)
{
    assert(!c->tx_pending);
    finishes++;
}

static void reset(void)
{
    window = 64;
    accepted = 0;
    waits = finishes = sends = flushes = wait_error = flush_error = 0;
    memset(replies, 0, sizeof(replies));
    memset(requested, 0, sizeof(requested));
    memset(bytes, 0, sizeof(bytes));
    leave_pending = true;
}
"""

CASES = r"""
int main(void)
{
    tcpconn_t c = {0};
    struct iovec v[] = {{"abcd", 4}, {"EFGH", 4}, {NULL, 0}};
    struct iovec empty[] = {{NULL, 0}, {NULL, 0}};

    /* Empty writes must not wait, flush, or touch connection state. */
    for (int blocking = 0; blocking < 2; blocking++) {
        reset();
        wait_error = -EPIPE;
        c.tx_pending = true;
        assert(tcp_writev2(&c, NULL, -1, blocking) == -EINVAL);
        assert(tcp_writev2(&c, NULL, 0, blocking) == 0);
        assert(tcp_writev2(&c, empty, 2, blocking) == 0);
        assert(waits == 0 && sends == 0 && flushes == 0 && finishes == 0);
        assert(c.tx_pending);
        c.tx_pending = false;
    }

    /* Trailing empties still flush, and leading/interior empties are skipped. */
    reset();
    replies[0] = replies[1] = 4;
    struct iovec sparse[] = {{NULL, 0}, v[0], {NULL, 0}, v[1], {NULL, 0}};
    assert(tcp_writev2(&c, sparse, 5, true) == 8);
    assert(!memcmp(bytes, "abcdEFGH", 8));
    assert(sends == 2 && flushes == 1 && finishes == 1);

    /* Window ends within the first or second vector, or on a boundary. */
    for (size_t w = 2; w <= 6; w += 2) {
        reset();
        window = w;
        replies[0] = MIN(w, 4);
        replies[1] = 2;
        assert(tcp_writev2(&c, v, 3, true) == (ssize_t)w);
        assert(accepted == w && !memcmp(bytes, "abcdEFGH", w));
        assert(requested[0] == MIN(w, 4));
        assert(sends == (w > 4 ? 2 : 1));
        if (w > 4) assert(requested[1] == 2);
        assert(flushes == 1 && finishes == 1);
    }

    /* Allocation-limited sends return a contiguous prefix, never the next iov. */
    for (int pending = 0; pending < 2; pending++) {
        reset();
        leave_pending = pending;
        replies[0] = 2;
        replies[1] = 4;
        assert(tcp_writev2(&c, v, 3, true) == 2);
        assert(sends == 1 && requested[0] == 4);
        assert(accepted == 2 && !memcmp(bytes, "ab", 2));
        assert(flushes == pending && finishes == 1);
    }

    /* Wait failures do no transmission or finish work. */
    int errors[] = {-EAGAIN, -EPIPE, -ECONNRESET};
    for (size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
        reset();
        wait_error = errors[i];
        assert(tcp_writev2(&c, v, 3, true) == errors[i]);
        assert(waits == 1 && sends == 0 && finishes == 0 && flushes == 0);
    }

    /* Sender failure/zero before acceptance is returned unchanged. */
    for (int i = 0; i < 2; i++) {
        reset();
        replies[0] = i ? -ENOBUFS : 0;
        assert(tcp_writev2(&c, v, 3, true) == replies[0]);
        assert(sends == 1 && flushes == 0 && finishes == 1);
    }

    /* Later sender/flush failures cannot erase already accepted bytes. */
    reset();
    replies[0] = 4;
    replies[1] = -ENOBUFS;
    flush_error = -EIO;
    assert(tcp_writev2(&c, v, 3, true) == 4);
    assert(accepted == 4 && !memcmp(bytes, "abcd", 4));
    assert(sends == 2 && flushes == 1 && finishes == 1);

    /* Preserve the existing flush return when no new bytes were accepted. */
    reset();
    c.tx_pending = true;
    replies[0] = -ENOBUFS;
    flush_error = -EIO;
    assert(tcp_writev2(&c, v, 3, true) == -EIO);
    assert(sends == 1 && flushes == 1 && finishes == 1);

    puts("PASS: tcp_writev2 prefix, flush, no-op and error behavior");
    return 0;
}
"""


def test_writev_behavior():
    with tempfile.TemporaryDirectory(prefix="caladan-writev-") as tmp:
        source = Path(tmp) / "writev.c"
        binary = Path(tmp) / "writev"
        source.write_text(STUBS + writev_function(current(NET + "tcp.c")) + CASES)
        subprocess.run(
            shlex.split(os.environ.get("CC", "cc"))
            + ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-Wno-sign-compare",
               str(source), "-o", str(binary)],
            check=True,
        )
        subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    test_writev_behavior()
