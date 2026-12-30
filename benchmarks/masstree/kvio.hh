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
#ifndef KVIO_H
#define KVIO_H
#include <string>
#include <vector>
#include <stdlib.h>
#include "string.hh"
#include "str.hh"

#if defined(SOCKET_MUX_USE_COMPLETION)
#include <socket_mux.h>

enum FLOW_URING_STATE {
    FLOW_URING_STATE_NONE,
    FLOW_URING_STATE_SUBMIT,
    FLOW_URING_STATE_PENDING,
};
#endif

// A latency-traced build tells socket-mux's tracer where each request and response ends
// (mux_trace_request_end/response_end). The completion build's flushes complete out of line: not framed.
#if defined(MUX_LATENCY_TRACE) && !defined(SOCKET_MUX_USE_COMPLETION)
#define MASSTREE_TRACE_FRAMES 1
#endif

struct kvout {
    int fd;
    char* buf;
    unsigned capacity; // allocated size of buf
    unsigned n;   // # of chars we've written to buf

#ifdef MASSTREE_RECORD_LINUX
    // A synchronous flush keeps buf intact through every retry. Ends are exclusive
    // offsets in that buffer, relative to the admitted prefix at flush entry.
    uint64_t admitted;
    unsigned* reply_ends;
    unsigned first_reply, nreplies;
    bool serializing;
    void record_open();
    // Each S expects an answer, including the handshake and warmup. Growth
    // can flush an older answer and part of this one before we know its end.
    void record_begin() {
        if (__builtin_expect(!reply_ends || serializing, 0))
            record_failed(reply_ends ? "missing reply end" : "missing stream origin");
        serializing = true;
    }
    void record_reply();
    void record_send(uint64_t now, size_t sent, size_t count);
    void record_failed(const char* why) const;
    void record_close();
#endif
#line 45

#if defined(SOCKET_MUX_USE_COMPLETION)
    struct mux_ring* ring;
    int ring_offset;
    FLOW_URING_STATE state;
    int opc;
    int sent;
    // The buffer the send in flight reads when buf outgrew it meanwhile: freed at its completion.
    char* retired;
#else
// Other backends keep bd68defc's line numbers (see mtd.cc).
#line 52
    bool failed;  // a flush failed, perhaps after a part of buf: nothing may follow it
#endif
#if defined(MASSTREE_TRACE_FRAMES)
    uint64_t trace_tx; // bytes sent since the connection began: the TX stream offset
    uint64_t* trace_ends; // TX stream offsets after the answers in buf: marked once they are sent
    unsigned trace_nends;
    unsigned trace_capacity; // allocated size of trace_ends
#endif

    inline void append(char c);
    inline char* reserve(int n);
    inline void adjust_length(int delta);
    inline void set_end(char* end);
    void grow(unsigned want);
};

#if defined(SOCKET_MUX_USE_COMPLETION)
kvout* new_kvout(int fd, int buflen, struct mux_ring* ring = NULL, int ring_offset = 0);
// The submission queue is full: submits its entries to make room. Exits if that fails.
void make_sq_room(struct mux_ring* ring, int fd);
#else
#line 67
kvout* new_kvout(int fd, int buflen);
#endif

kvout* new_bufkvout();
void kvout_reset(kvout* kv);
void free_kvout(kvout* kv);
int kvwrite(kvout* kv, const void* buf, unsigned int n);
int kvflush(kvout* kv);
#if defined(MASSTREE_TRACE_FRAMES)
// An answer ends at buf's end: the flush that sends its last byte tells the tracer.
void kvout_response_end(kvout* kv);
#endif

inline void kvout::append(char c) {
    if (n == capacity)
        grow(0);
    buf[n] = c;
    ++n;
}

inline char* kvout::reserve(int nchars) {
    if (n + nchars > capacity)
        grow(n + nchars);
    return buf + n;
}

inline void kvout::adjust_length(int delta) {
    masstree_precondition(n + delta <= capacity);
    n += delta;
}

inline void kvout::set_end(char* x) {
    masstree_precondition(x >= buf && x <= buf + capacity);
    n = x - buf;
}

#endif
