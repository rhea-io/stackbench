#ifndef MEMCACHED_MUX_H
#define MEMCACHED_MUX_H
#include <pthread.h>
#include <libevent_mux.h>

/* Only memcached's native mutexes participate in these critical sections. */
int mc_mutex_lock(pthread_mutex_t *lock);
int mc_mutex_trylock(pthread_mutex_t *lock);
int mc_mutex_unlock(pthread_mutex_t *lock);
int mc_thread_join(pthread_t thread, void **result);
void mc_socket_error(const char *message);
#endif
