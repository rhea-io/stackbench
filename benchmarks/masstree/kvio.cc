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
#include <socket_mux_worker.h>
extern "C" int masstree_worker_stopping();
#endif

#ifdef MASSTREE_RECORD_LINUX
#include <x86intrin.h>
#define RECORD_SENT(kv, sent, cc) \
    if ((cc) > 0 && (kv)->reply_ends) (kv)->record_send(__rdtsc(), sent, cc);
#define RECORD_FAILED(kv) if ((kv)->reply_ends) (kv)->record_failed("send failed");
#else
#define RECORD_SENT(kv, sent, cc)
#define RECORD_FAILED(kv)
#endif
#line 39
// API to allocate a new kvout.
#if defined(SOCKET_MUX_USE_COMPLETION)
kvout* new_kvout(int fd, int buflen, struct mux_ring* ring, int ring_offset)
#else
kvout* new_kvout(int fd, int buflen)
#endif
{
    kvout* kv = (kvout*) malloc(sizeof(kvout));
    assert(kv);
    memset(kv, 0, sizeof(*kv));
    kv->capacity = buflen;
    kv->buf = (char*) malloc(kv->capacity);
#if defined(SOCKET_MUX_USE_COMPLETION)
    kv->ring = ring;
    kv->ring_offset = ring_offset;
    kv->state = FLOW_URING_STATE::FLOW_URING_STATE_NONE;
    kv->opc = MUX_OP_SEND;
    kv->sent = 0;
#endif
    assert(kv->buf);
    kv->fd = fd;
#ifdef MASSTREE_RECORD_LINUX
    if (fd >= 0)
        kv->record_open();
#endif
#line 60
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
#ifdef MASSTREE_RECORD_LINUX
    kv->record_close();
#endif
#line 85
    if (kv->buf)
        free(kv->buf);
    kv->buf = 0;
#if defined(MASSTREE_TRACE_FRAMES)
    free(kv->trace_ends);
#endif
    free(kv);
}

int kvflush(kvout* kv) {
    assert(kv->fd >= 0);

#if defined(SOCKET_MUX_USE_COMPLETION)
    if (kv->n == 0) {
        return 0;
    }

    if (kv->state == FLOW_URING_STATE::FLOW_URING_STATE_SUBMIT || kv->state == FLOW_URING_STATE::FLOW_URING_STATE_PENDING) {
        // printf("[tid %d] [fd %d] set send pending\n", gettid(), kv->fd);
        kv->state = FLOW_URING_STATE::FLOW_URING_STATE_PENDING;
        return 0;
    }
    // printf("[tid %d] [fd %d] issue send, sent: %d, len: %d, n: %d\n", gettid(), kv->fd, kv->sent, kv->n - kv->sent, kv->n);
    int r;
    while ((r = mux_submit_send(kv->ring, kv->ring_offset, kv->buf + kv->sent, kv->n - kv->sent, 0, &kv->opc, 1))
           == -EAGAIN)
        make_sq_room(kv->ring, kv->fd);
    if (r != 0) {
        mux_worker_guard guard;
        fprintf(stderr, "[fd %d] mux_submit_send: %s (%d)\n", kv->fd, strerror(-r), -r);
        _Exit(EXIT_FAILURE);
    }
    kv->state = FLOW_URING_STATE::FLOW_URING_STATE_SUBMIT;
    return 0;
#else
// Other backends keep bd68defc's line numbers (see mtd.cc).
#line 109
    size_t sent = 0;

    if (kv->failed) {
        kv->n = 0;
        return -1;
    }

    while (kv->n > sent) {

#ifdef SOCKET_MUX_ENABLED
        ssize_t cc = mux_send(kv->fd, kv->buf + sent, kv->n - sent, 0); RECORD_SENT(kv, sent, cc)
#else
        ssize_t cc = write(kv->fd, kv->buf + sent, kv->n - sent);
#endif
        if (cc <= 0) {
#ifdef SOCKET_MUX_ENABLED
            int error = mux_errno();
#else
            int error = errno;
#endif
            if (error == EWOULDBLOCK || error == EAGAIN) {
#ifdef SOCKET_MUX_ENABLED
                if (masstree_worker_stopping()) {
                    kv->failed = true; RECORD_FAILED(kv)
                    kv->n = 0;
                    return -1;
                }
                mux_worker_yield();
#else
                usleep(1);
#endif
                continue;
            }
#ifdef SOCKET_MUX_ENABLED
            mux_worker_guard guard;
#endif
            printf("write error! %d: %s\n", error, strerror(error));
            kv->failed = true; RECORD_FAILED(kv)
            kv->n = 0;
            return -1;
        }
        sent += cc;
#if defined(MASSTREE_TRACE_FRAMES)
        kv->trace_tx += cc;
#endif
    }
    kv->n = 0;
#if defined(MASSTREE_TRACE_FRAMES)
    for (unsigned i = 0; i < kv->trace_nends; ++i)
        mux_trace_response_end(kv->fd, kv->trace_ends[i]);
    kv->trace_nends = 0;
#endif
    return sent;
#endif

}

#if defined(MASSTREE_TRACE_FRAMES)
void kvout_response_end(kvout* kv) {
    if (kv->trace_nends == kv->trace_capacity) {
        kv->trace_capacity = kv->trace_capacity ? 2 * kv->trace_capacity : 64;
        kv->trace_ends = (uint64_t*) realloc(kv->trace_ends, kv->trace_capacity * sizeof(uint64_t));
        always_assert(kv->trace_ends);
    }
    kv->trace_ends[kv->trace_nends++] = kv->trace_tx + kv->n;
}
#endif

// API
void kvout::grow(unsigned want) {
    if (fd >= 0)
        kvflush(this);
    if (want == 0)
        want = capacity + 1;
    while (want > capacity)
        capacity *= 2;
#if defined(SOCKET_MUX_USE_COMPLETION)
    if (state != FLOW_URING_STATE::FLOW_URING_STATE_NONE && !retired) {
        // The send in flight reads buf: it keeps that buffer, the output moves to a copy.
        char* bigger = (char*) malloc(capacity);
        if (!bigger) {
            mux_worker_guard guard;
            fprintf(stderr, "[fd %d] kvout: no memory for %u bytes\n", fd, capacity);
            _Exit(EXIT_FAILURE);
        }
        memcpy(bigger, buf, n);
        retired = buf;
        buf = bigger;
        return;
    }
#else
#line 157
#endif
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

#if defined(SOCKET_MUX_USE_COMPLETION)
void make_sq_room(struct mux_ring* ring, int fd) {
    int r = mux_ring_submit(ring);
    if (r <= 0) {
        mux_worker_guard guard;
        fprintf(stderr, "[fd %d] mux_ring_submit of a full submission queue: %s (%d)\n", fd,
                r ? strerror(-r) : "nothing submitted", -r);
        _Exit(EXIT_FAILURE);
    }
}
#endif
