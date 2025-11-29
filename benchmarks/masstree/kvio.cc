/* Masstree
 * Eddie Kohler, Yandong Mao, Robert Morris
 * Copyright (c) 2012-2014 President and Fellows of Harvard College
 * Copyright (c) 2012-2014 Massachusetts Institute of Technology
 *
 * Permission is hereby granted, free of charge, to any person obtaining a
 * copy of this software and associated documentation files (the "Software"),
 * to deal in the Software without restriction, subject to the conditions
 * listed in the Masstree LICENSE file. These conditions include: you must
 * preserve this copyright notice, and you cannot mention the copyright
 * holders in advertising related to the Software without their permission.
 * The Software is provided WITHOUT ANY WARRANTY, EXPRESS OR IMPLIED. This
 * notice is a summary of the Masstree LICENSE file; the license in that file
 * is legally binding.
 */
// buffered read and write for kvc/kvd.
// stdio is good but not quite what I want.
// need to be able to check if any input
// available, and do non-blocking check.
// also, fwrite just isn't very fast, at
// least on the Mac.

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <sys/select.h>
#include <sys/time.h>
#include <assert.h>
#include <errno.h>
#include "kvio.hh"

#ifdef SOCKET_MUX_ENABLED
#include <socket_mux.h>
#endif

// API to allocate a new kvout.
#if defined(USE_LIBURING) && defined(USE_LINUX)
kvout* new_kvout(int fd, int buflen, struct io_uring* ring, int ring_offset)
#else
kvout* new_kvout(int fd, int buflen)
#endif
{
    kvout* kv = (kvout*) malloc(sizeof(kvout));
    assert(kv);
    memset(kv, 0, sizeof(*kv));
    kv->capacity = buflen;
    kv->buf = (char*) malloc(kv->capacity);
#if defined(USE_LIBURING) && defined(USE_LINUX)
    kv->ring = ring;
    kv->ring_offset = ring_offset;
    kv->state = FLOW_URING_STATE::FLOW_URING_STATE_NONE;
    kv->opc = IORING_OP_SEND;
    kv->sent = 0;
#endif
    assert(kv->buf);
    kv->fd = fd;
    return kv;
}

// API to allocate a new kvout for a buffer, no fd.
kvout* new_bufkvout() {
    kvout *kv = (kvout*) malloc(sizeof(kvout));
    assert(kv);
    memset(kv, 0, sizeof(*kv));
    kv->capacity = 256;
    kv->buf = (char*) malloc(kv->capacity);
    assert(kv->buf);
    kv->n = 0;
    kv->fd = -1;
    return kv;
}

// API to clear out a buf kvout.
void kvout_reset(kvout* kv) {
    assert(kv->fd < 0);
    kv->n = 0;
}

// API to free a kvout.
// does not close() the fd.
void free_kvout(kvout* kv) {
    if (kv->buf)
        free(kv->buf);
    kv->buf = 0;
    free(kv);
}

int kvflush(kvout* kv) {
    assert(kv->fd >= 0);

#if defined(USE_LIBURING) && defined(USE_LINUX)
    if (kv->n == 0) {
        return 0;
    }

    if (kv->state == FLOW_URING_STATE::FLOW_URING_STATE_SUBMIT || kv->state == FLOW_URING_STATE::FLOW_URING_STATE_PENDING) {
        // printf("[tid %d] [fd %d] set send pending\n", gettid(), kv->fd);
        kv->state = FLOW_URING_STATE::FLOW_URING_STATE_PENDING;
        return 0;
    }
    struct io_uring_sqe* sqe = io_uring_get_sqe(kv->ring);
    // printf("[tid %d] [fd %d] issue send, sent: %d, len: %d, n: %d\n", gettid(), kv->fd, kv->sent, kv->n - kv->sent, kv->n);
    io_uring_prep_send(sqe, kv->ring_offset, kv->buf + kv->sent, kv->n - kv->sent, 0);
    sqe->flags |= IOSQE_FIXED_FILE;

    io_uring_sqe_set_data(sqe, &kv->opc);
    kv->state = FLOW_URING_STATE::FLOW_URING_STATE_SUBMIT;
    return 0;
#else
    size_t sent = 0;

    while (kv->n > sent) {

#ifdef SOCKET_MUX_ENABLED
        ssize_t cc = mux_send(kv->fd, kv->buf + sent, kv->n - sent, 0);
#else
        ssize_t cc = write(kv->fd, kv->buf + sent, kv->n - sent);
#endif
        if (cc <= 0) {
            if (errno == EWOULDBLOCK) {
                usleep(1);
                continue;
            }
            printf("write error! %d: %s\n", errno, strerror(errno));
            return -1;
        }
        sent += cc;
    }
    kv->n = 0;
    return sent;
#endif

}

// API
void kvout::grow(unsigned want) {
    if (fd >= 0)
        kvflush(this);
    if (want == 0)
        want = capacity + 1;
    while (want > capacity)
        capacity *= 2;
    buf = (char*) realloc(buf, capacity);
    assert(buf);
}

int kvwrite(kvout* kv, const void* buf, unsigned n) {
    if (kv->n + n > kv->capacity && kv->fd >= 0)
        kvflush(kv);
    if (kv->n + n > kv->capacity)
        kv->grow(kv->n + n);
    memcpy(kv->buf + kv->n, buf, n);
    kv->n += n;
    return n;
}
