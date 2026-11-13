#ifndef SOCKET_MUX_IX_H
#define SOCKET_MUX_IX_H

#if defined (USE_IX)

#include <stdint.h>

struct ix_thread_initializer {
    int index;
    int batch_depth;
};

#define BACKEND_THREAD_INITIALIZER struct ix_thread_initializer
#define EPOLL_EVENT_TYPE struct epoll_event

/* Ends the calling thread's owner after its last call: waits until IX released
 * every descriptor the owner closed (ix_close_wait: a close waits for the peer
 * to acknowledge its data, then for its return), then ends its context
 * (ix_fini), whose index is never used again. 0, or -1 with errno: ENOTSUP on a
 * thread without an owner, ETIMEDOUT if closes were still open after
 * MUX_IX_CLOSE_WAIT_MS (the context ends nonetheless). */
#define MUX_IX_CLOSE_WAIT_MS 10000
int mux_ix_worker_fini(void);

#endif
#endif
