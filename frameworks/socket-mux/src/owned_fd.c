#define _GNU_SOURCE
#if defined(USE_IX) || defined(USE_MTCP)
#include "socket_mux.h"
#include "owned_fd.h"
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <time.h>
#include <unistd.h>
#if defined(USE_IX)
#define NO_DUNE
#include <ix_socket.h>
#else
/* Only the numeric API values coincide; the two event structures do not. */
_Static_assert(EPOLL_CTL_ADD == (uint32_t)MTCP_EPOLL_CTL_ADD &&
               EPOLL_CTL_DEL == (uint32_t)MTCP_EPOLL_CTL_DEL &&
               EPOLL_CTL_MOD == (uint32_t)MTCP_EPOLL_CTL_MOD &&
               EPOLLIN == (uint32_t)MTCP_EPOLLIN && EPOLLOUT == (uint32_t)MTCP_EPOLLOUT &&
               EPOLLERR == (uint32_t)MTCP_EPOLLERR && EPOLLHUP == (uint32_t)MTCP_EPOLLHUP &&
               EPOLLRDHUP == (uint32_t)MTCP_EPOLLRDHUP && EPOLLPRI == (uint32_t)MTCP_EPOLLPRI &&
               EPOLLRDNORM == (uint32_t)MTCP_EPOLLRDNORM && EPOLLRDBAND == (uint32_t)MTCP_EPOLLRDBAND &&
               EPOLLWRNORM == (uint32_t)MTCP_EPOLLWRNORM && EPOLLWRBAND == (uint32_t)MTCP_EPOLLWRBAND &&
               EPOLLMSG == (uint32_t)MTCP_EPOLLMSG && EPOLLONESHOT == (uint32_t)MTCP_EPOLLONESHOT &&
               EPOLLET == (uint32_t)MTCP_EPOLLET, "mTCP epoll values differ");
#endif

struct owned_fd {
    int backend;
    unsigned char kind;
    unsigned char native_first;
};
struct owner_index {
    struct owner_index *next;
    int index;
};
static _Thread_local struct owned_fd *local_fds;
static _Thread_local size_t local_size;
static _Thread_local struct owner_index *owner;
#if defined(USE_MTCP)
static _Thread_local int network_epoll = -1;
#endif
/* Only allocation, retirement and foreign-fd classification take this lock.
 * The registry distinguishes other workers' reservations from native fds. */
static pthread_mutex_t registry_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned char *registry;
static size_t registry_size;
static struct owner_index *indices;
static pthread_key_t cleanup_key;
static pthread_once_t cleanup_once = PTHREAD_ONCE_INIT;
static int cleanup_error;

static int fail(int error) { errno = error; return -1; }
static void thread_cleanup(void *unused) { (void)unused; mux_owned_thread_fini(); }
static void cleanup_init(void) { cleanup_error = pthread_key_create(&cleanup_key, thread_cleanup); }

int mux_owned_thread_index(void) { return owner ? owner->index : -1; }
int mux_owned_thread_init(int index)
{
    if (index < 0) return fail(EINVAL);
    if (owner) return owner->index == index ? 0 : fail(EBUSY);
    pthread_once(&cleanup_once, cleanup_init);
    if (cleanup_error) return fail(cleanup_error);
    struct owner_index *p = malloc(sizeof(*p));
    if (!p) return -1;
    int error = pthread_setspecific(cleanup_key, p);
    if (error) { free(p); return fail(error); }
    pthread_mutex_lock(&registry_lock);
    for (struct owner_index *q = indices; q; q = q->next)
        if (q->index == index) {
            pthread_mutex_unlock(&registry_lock);
            pthread_setspecific(cleanup_key, NULL);
            free(p);
            return fail(EBUSY);
        }
    p->index = index;
    p->next = indices;
    indices = owner = p;
    pthread_mutex_unlock(&registry_lock);
    return 0;
}

int mux_owned_kind(int fd)
{
    if (fd >= 0 && (size_t)fd < local_size && local_fds[fd].kind)
        return local_fds[fd].kind;
    pthread_mutex_lock(&registry_lock);
    int foreign = fd >= 0 && (size_t)fd < registry_size && registry[fd];
    pthread_mutex_unlock(&registry_lock);
    return foreign ? -EXDEV : 0;
}

static struct owned_fd *lookup(int fd, int kind)
{
    if (fd >= 0 && (size_t)fd < local_size && local_fds[fd].kind &&
        (!kind || local_fds[fd].kind == kind)) return &local_fds[fd];
    fail(mux_owned_kind(fd) == -EXDEV ? EXDEV : EBADF);
    return NULL;
}
int mux_owned_socket(int fd)
{
    struct owned_fd *p = lookup(fd, 1);
    return p ? p->backend : -1;
}

static int backend_close(int fd, int kind)
{
#if defined(USE_IX)
    (void)kind;
    return ix_close(fd);
#else
    if (kind == 1 && mtcp_getsock_abort(mtcp_context, fd) > 0) {
        errno = 0;
        int ret = mtcp_abort(mtcp_context, fd);
        /* Abort cannot free a listener or an unconnected stream. */
        if (!ret || (errno != ENOTCONN && errno != ENOTSOCK)) return ret;
    }
    return mtcp_close(mtcp_context, fd);
#endif
}

int mux_owned_wrap(int backend_fd, int kind, int cloexec)
{
    if (backend_fd < 0) {
        if (errno < 0) errno = -errno;
        return -1;
    }
    int fd = kind == 2 ? epoll_create1(cloexec ? EPOLL_CLOEXEC : 0) :
        eventfd(0, EFD_NONBLOCK | (cloexec ? EFD_CLOEXEC : 0));
    if (fd < 0) goto error;
    size_t size = (size_t)fd + 1;
    if (size > local_size) {
        if (size < local_size * 2) size = local_size * 2;
        struct owned_fd *p = reallocarray(local_fds, size, sizeof(*p));
        if (!p) goto error;
        memset(p + local_size, 0, (size - local_size) * sizeof(*p));
        local_fds = p;
        local_size = size;
    }
    pthread_mutex_lock(&registry_lock);
    if ((size_t)fd >= registry_size) {
        size = (size_t)fd + 1;
        if (size < registry_size * 2) size = registry_size * 2;
        unsigned char *p = realloc(registry, size);
        if (!p) { pthread_mutex_unlock(&registry_lock); goto error; }
        memset(p + registry_size, 0, size - registry_size);
        registry = p;
        registry_size = size;
    }
    registry[fd] = 1;
    pthread_mutex_unlock(&registry_lock);
    local_fds[fd] = (struct owned_fd){.backend = backend_fd, .kind = kind};
#if defined(USE_MTCP)
    if (kind == 2) network_epoll = fd;
#endif
    return fd;
error:;
    int error = errno;
    if (fd >= 0) close(fd);
    backend_close(backend_fd, kind);
    return fail(error);
}

int mux_owned_close(int fd)
{
    struct owned_fd *p = lookup(fd, 0);
    if (!p) return -1;
#if defined(USE_MTCP)
    if (p->kind == 2) {
        /* mTCP keeps interests on sockets, not on the epoll object. */
        for (size_t i = 0; i < local_size; ++i)
            if (local_fds[i].kind == 1)
                mtcp_epoll_ctl(mtcp_context, p->backend, MTCP_EPOLL_CTL_DEL,
                               local_fds[i].backend, NULL);
        network_epoll = -1;
    }
#endif
    int ret = backend_close(p->backend, p->kind);
    int error = errno;
    p->kind = 0;
    pthread_mutex_lock(&registry_lock);
    registry[fd] = 0;
    int closed = close(fd);
    if (!ret && closed) { ret = -1; error = errno; }
    pthread_mutex_unlock(&registry_lock);
    errno = error;
    return ret;
}

void mux_owned_thread_fini(void)
{
    if (!owner) return;
    int saved = errno;
    /* Close sockets before epolls, while the backend context still exists. */
    for (int kind = 1; kind <= 2; ++kind)
        for (size_t i = 0; i < local_size; ++i)
            if (local_fds[i].kind == kind) mux_owned_close((int)i);
#if defined(USE_IX)
    ix_fini();
#endif
    free(local_fds);
    local_fds = NULL;
    local_size = 0;
#if defined(USE_MTCP)
    if (mtcp_context) {
        mtcp_destroy_context(mtcp_context);
        mtcp_context = NULL;
    }
#endif
    /* Context indices are one-shot: neither backend offers safe context reuse.
     * Keep the small process-lifetime index claim, not any descriptors or TLS. */
    owner = NULL;
    pthread_setspecific(cleanup_key, NULL);
    errno = saved;
}

int mux_owned_epoll_create(int size, int flags)
{
    if (size <= 0 || (flags & ~EPOLL_CLOEXEC)) return fail(EINVAL);
    if (!owner) return fail(EPERM);
#if defined(USE_IX)
    int fd = ix_epoll_create(size);
#else
    if (network_epoll >= 0) return fail(EOPNOTSUPP);
    int fd = mtcp_epoll_create(mtcp_context, size);
#endif
    return mux_owned_wrap(fd, 2, flags & EPOLL_CLOEXEC);
}

int mux_owned_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event)
{
    struct owned_fd *ep = lookup(epfd, 2);
    if (!ep) return -1;
    int sock = mux_owned_socket(fd);
    if (sock < 0) return -1;
    if (op != EPOLL_CTL_ADD && op != EPOLL_CTL_MOD && op != EPOLL_CTL_DEL)
        return fail(EINVAL);
    if (op != EPOLL_CTL_DEL && !event) return fail(EFAULT);
#if defined(USE_IX)
    /* IX masks ET in place; don't modify the caller's event. */
    struct epoll_event copy = event ? *event : (struct epoll_event){0};
    return ix_epoll_ctl(ep->backend, op, sock, &copy);
#else
    struct mtcp_epoll_event copy = {0};
    if (event) { copy.events = event->events; copy.data.u64 = event->data.u64; }
    return mtcp_epoll_ctl(mtcp_context, ep->backend, op, sock, &copy);
#endif
}

int mux_owned_epoll_ctl_native(int epfd, int op, int fd, struct epoll_event *event)
{
    if (!lookup(epfd, 2)) return -1;
    int kind = mux_owned_kind(fd);
    if (kind) return fail(kind < 0 ? -kind : EINVAL);
    return epoll_ctl(epfd, op, fd, event);
}

static int network_wait(int backend, struct epoll_event *events, int count)
{
#if defined(USE_IX)
    /* count == 0 still progresses IX, without consuming any network event. */
    return ix_epoll_wait(backend, events, count, 0);
#else
    /* mTCP progresses on its separate stack thread. Layout is not epoll_event. */
    if (!count) return 0;
    struct mtcp_epoll_event batch[64];
    if (count > 64) count = 64;
    int ret = mtcp_epoll_wait(mtcp_context, backend, batch, count, 0);
    for (int i = 0; i < ret; ++i) {
        events[i].events = batch[i].events;
        events[i].data.u64 = batch[i].data.u64;
    }
    return ret;
#endif
}

static uint64_t monotonic_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

int mux_owned_epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout)
{
    struct owned_fd *ep = lookup(epfd, 2);
    if (!ep) return -1;
    if (maxevents <= 0 || maxevents > INT_MAX / (int)sizeof(*events)) return fail(EINVAL);
    if (!events) return fail(EFAULT);
    int saved = errno;
    uint64_t start = monotonic_ns();
    uint64_t budget = timeout > 0 ? (uint64_t)timeout * 1000000 : 0;
    /* Block between polling syscalls so a handled signal cannot be lost in a
     * userspace busy loop. ppoll atomically restores the caller's mask and
     * delivers EINTR, without ever blocking stack progress on a kernel fd. */
    sigset_t all, original;
    sigfillset(&all);
    int error = pthread_sigmask(SIG_BLOCK, &all, &original);
    if (error) return fail(error);
    int ret;
    for (;;) {
        struct timespec zero = {0};
        if (ppoll(NULL, 0, &zero, &original) < 0) { ret = -1; break; }
        int first = ep->native_first;
        int n = first ? epoll_wait(epfd, events, maxevents, 0) :
                        network_wait(ep->backend, events, maxevents);
        if (n < 0) { ret = -1; break; }
        int remaining = maxevents - n;
        /* Alternate priority even at maxevents == 1. If native filled the
         * array, a zero-capacity IX poll still drives its userspace stack. */
        int m = first ? network_wait(ep->backend, events + n, remaining) :
            remaining ? epoll_wait(epfd, events + n, remaining, 0) : 0;
        if (m < 0 && !n) { ret = -1; break; }
        if (n || m > 0) {
            ep->native_first = !first;
            ret = n + (m > 0 ? m : 0);
            break;
        }
        if (!timeout || (timeout > 0 && monotonic_ns() - start >= budget)) {
            ret = 0;
            break;
        }
    }
    error = ret < 0 ? errno : saved;
    pthread_sigmask(SIG_SETMASK, &original, NULL);
    errno = error;
    return ret;
}
#endif
