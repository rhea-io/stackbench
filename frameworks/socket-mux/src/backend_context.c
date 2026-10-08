#if defined(USE_IX) || defined(USE_MTCP)
#include "socket_mux.h"
#include "backend_context.h"
#include <pthread.h>
#include <stdlib.h>
#include <stdio.h>
#if defined(USE_IX)
#define NO_DUNE
#include <ix_socket.h>
#endif

/* Cold-path context claims only; socket handles belong to the engine. */
struct owner_index {
    struct owner_index *next;
    int index;
};
static _Thread_local struct owner_index *owner;
static pthread_mutex_t context_lock = PTHREAD_MUTEX_INITIALIZER;
static struct owner_index *indices;
static pthread_key_t cleanup_key;
static pthread_once_t cleanup_once = PTHREAD_ONCE_INIT;
static int cleanup_error;

static int fail(int error) { errno = error; return -1; }
static void thread_cleanup(void *unused)
{
    (void)unused;
    if (mux_context_fini()) perror("socket-mux context shutdown");
}
static void cleanup_init(void) { cleanup_error = pthread_key_create(&cleanup_key, thread_cleanup); }

int mux_context_index(void) { return owner ? owner->index : -1; }
int mux_context_init(int index)
{
    if (index < 0) return fail(EINVAL);
    if (owner) return owner->index == index ? 0 : fail(EBUSY);
    pthread_once(&cleanup_once, cleanup_init);
    if (cleanup_error) return fail(cleanup_error);
    struct owner_index *p = malloc(sizeof(*p));
    if (!p) return -1;
    int error = pthread_setspecific(cleanup_key, p);
    if (error) { free(p); return fail(error); }
    pthread_mutex_lock(&context_lock);
    for (struct owner_index *q = indices; q; q = q->next)
        if (q->index == index) {
            pthread_mutex_unlock(&context_lock);
            pthread_setspecific(cleanup_key, NULL);
            free(p);
            return fail(EBUSY);
        }
    p->index = index;
    p->next = indices;
    indices = owner = p;
    pthread_mutex_unlock(&context_lock);
    return 0;
}

int mux_context_fini(void)
{
    if (!owner) return 0;
    int saved = errno;
    int ret = 0;
#if defined(USE_IX)
    ix_fini();
#else
    if (mtcp_context) {
        /* Close requests are asynchronous; keep the process alive until the
         * engine confirms delivery, without waiting for peer close/TIME_WAIT. */
        ret = mtcp_destroy_context_wait(mtcp_context, 5000);
        if (ret) saved = errno;
        mtcp_context = NULL;
    }
#endif
    /* Backend context indices cannot safely be reused during this process. */
    owner = NULL;
    pthread_setspecific(cleanup_key, NULL);
    errno = saved;
    return ret;
}
#endif
