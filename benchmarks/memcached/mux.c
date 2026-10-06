/* Scoped memcached locks: a green worker must not be preempted while owning
 * a native mutex. No pthread symbols or pthread APIs are interposed. */
#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include "mux.h"
#include "socket_mux.h"
#include "socket_mux_worker.h"

struct lock_state { unsigned depth; int token; };
static const char lock_key;
static struct lock_state *lock_state(void) {
    struct lock_state *s = mux_worker_local(&lock_key, sizeof(*s));
    if (!s) abort();
    return s;
}

static int worker_lock(pthread_mutex_t *lock, int try_only) {
    if (!mux_worker_active())
        return try_only ? pthread_mutex_trylock(lock) : pthread_mutex_lock(lock);
    struct lock_state *s = lock_state();
    for (;;) {
        int token = mux_worker_critical_enter();
        int ret = !try_only && s->depth ? pthread_mutex_lock(lock) :
            pthread_mutex_trylock(lock);
        if (!ret) {
            if (s->depth++ == 0) s->token = token;
            else mux_worker_critical_exit(token);
            return 0;
        }
        mux_worker_critical_exit(token);
        if (try_only || ret != EBUSY) return ret;
        /* No lock is held here: parking/yielding inside a guard is forbidden. */
        mux_worker_yield();
    }
}
int mc_mutex_lock(pthread_mutex_t *lock) { return worker_lock(lock, 0); }
int mc_mutex_trylock(pthread_mutex_t *lock) { return worker_lock(lock, 1); }
int mc_mutex_unlock(pthread_mutex_t *lock) {
    if (!mux_worker_active()) return pthread_mutex_unlock(lock);
    struct lock_state *s = lock_state();
    int ret = pthread_mutex_unlock(lock);
    assert(s->depth > 0);
    if (!ret && --s->depth == 0) mux_worker_critical_exit(s->token);
    return ret;
}
int mc_thread_join(pthread_t thread, void **result) {
    if (!mux_worker_active()) return pthread_join(thread, result);
    int ret;
    while ((ret = pthread_tryjoin_np(thread, result)) == EBUSY) mux_worker_yield();
    return ret;
}

#include <stdio.h>
#include <string.h>

void mc_socket_error(const char *message) {
    int error = mux_errno();
    fprintf(stderr, "%s: %s\n", message, strerror(error));
}
