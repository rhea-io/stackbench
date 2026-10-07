#ifndef MEMCACHED_MUX_H
#define MEMCACHED_MUX_H
#include <pthread.h>

/* Only memcached's native mutexes participate in these critical sections. */
int mc_mutex_lock(pthread_mutex_t *lock);
int mc_mutex_trylock(pthread_mutex_t *lock);
int mc_mutex_unlock(pthread_mutex_t *lock);
int mc_thread_join(pthread_t thread, void **result);
void mc_socket_error(const char *message);
/* Supplied by the mux libevent backend; never expose its private epoll fd. */
struct event_base;
struct mux_worker;
int event_base_mux_listener(struct event_base *base, int fd,
        struct mux_worker *worker);
#endif
