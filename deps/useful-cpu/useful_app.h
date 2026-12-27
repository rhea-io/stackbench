/* The useful time (useful_cpu.h) of an application's thread that polls its
 * network stack, for the adapters of TAS and VPP in frameworks/. A round runs
 * from one return of the poll to the next. It is useful if the poll that began
 * it returned events, or if the application moved data, accepted or closed a
 * connection in it: SPDK answers the requests that its own pollers completed
 * without an event.
 *
 * Include it after the stack's own header: it puts the counting around the
 * stack's calls, so that code shared with other stacks stays as it is. */
#ifndef STACKBENCH_USEFUL_APP_H
#define STACKBENCH_USEFUL_APP_H

#include <pthread.h>
#include <stdlib.h>
#include <sys/types.h>

#include "useful_cpu.h"

struct useful_app {
    struct useful_cpu *cpu; /* since the thread's first poll */
    int handled;            /* something, in this round */
};
/* weak: the files of an adapter share it */
__attribute__((weak)) _Thread_local struct useful_app useful_app;
static pthread_key_t useful_app_key;
static pthread_once_t useful_app_once = PTHREAD_ONCE_INIT;

static void useful_app_end(void *cpu)
{
    useful_cpu_print(cpu, "app", stderr);
    free(cpu);
}

static void useful_app_key_init(void)
{
    if (pthread_key_create(&useful_app_key, useful_app_end)) abort();
}

static __attribute__((noinline, cold, unused)) void useful_app_begin(void)
{
    struct useful_cpu *u = calloc(1, sizeof(*u));
    if (!u || pthread_once(&useful_app_once, useful_app_key_init) || pthread_setspecific(useful_app_key, u)) abort();
    useful_cpu_begin(u);
    useful_app.cpu = u;
}

/* A thread prints when it ends. One that goes on, as SPDK's main reactor does,
 * prints with this. */
static __attribute__((unused)) void useful_app_print(void)
{
    if (!useful_app.cpu) return;
    pthread_setspecific(useful_app_key, NULL);
    useful_app_end(useful_app.cpu);
    useful_app.cpu = NULL;
}

/* A poll returned n events. */
static inline int useful_app_polled(int n)
{
    if (__builtin_expect(!useful_app.cpu, 0)) useful_app_begin();
    else useful_cpu_round(useful_app.cpu, __rdtsc(), useful_app.handled);
    useful_app.handled = n > 0;
    return n;
}

/* A read or write returned rc. */
static inline ssize_t useful_app_moved(ssize_t rc)
{
    if (rc > 0) useful_app.handled = 1;
    return rc;
}

/* An accept or close returned rc. */
static inline int useful_app_changed(int rc)
{
    if (rc >= 0) useful_app.handled = 1;
    return rc;
}

/* A poll that may wait first polls without waiting: the wait is then a round of
 * its own, and idle. */
#define USEFUL_APP_POLL(poll, ep, events, max, timeout) ({ \
    int n_ = useful_app_polled(poll(ep, events, max, 0)); \
    if (n_ == 0 && (timeout) != 0) n_ = useful_app_polled(poll(ep, events, max, timeout)); \
    n_; })

#if defined(USE_TAS)
#define tas_epoll_wait(ep, events, max, timeout) USEFUL_APP_POLL(tas_epoll_wait, ep, events, max, timeout)
#define tas_accept(...) useful_app_changed(tas_accept(__VA_ARGS__))
#define tas_close(...) useful_app_changed(tas_close(__VA_ARGS__))
#define tas_read(...) useful_app_moved(tas_read(__VA_ARGS__))
#define tas_readv(...) useful_app_moved(tas_readv(__VA_ARGS__))
#define tas_recv(...) useful_app_moved(tas_recv(__VA_ARGS__))
#define tas_recvfrom(...) useful_app_moved(tas_recvfrom(__VA_ARGS__))
#define tas_recvmsg(...) useful_app_moved(tas_recvmsg(__VA_ARGS__))
#define tas_write(...) useful_app_moved(tas_write(__VA_ARGS__))
#define tas_writev(...) useful_app_moved(tas_writev(__VA_ARGS__))
#define tas_send(...) useful_app_moved(tas_send(__VA_ARGS__))
#define tas_sendto(...) useful_app_moved(tas_sendto(__VA_ARGS__))
#define tas_sendmsg(...) useful_app_moved(tas_sendmsg(__VA_ARGS__))
#elif defined(USE_VPP)
/* VPP's adapters poll without waiting themselves before they wait. */
#define vppcom_epoll_wait(...) useful_app_polled(vppcom_epoll_wait(__VA_ARGS__))
#define vppcom_session_accept(...) useful_app_changed(vppcom_session_accept(__VA_ARGS__))
#define vppcom_session_close(...) useful_app_changed(vppcom_session_close(__VA_ARGS__))
#define vppcom_session_read(...) useful_app_moved(vppcom_session_read(__VA_ARGS__))
#define vppcom_session_recvfrom(...) useful_app_moved(vppcom_session_recvfrom(__VA_ARGS__))
#define vppcom_session_write(...) useful_app_moved(vppcom_session_write(__VA_ARGS__))
#define vppcom_session_write_segments(...) useful_app_moved(vppcom_session_write_segments(__VA_ARGS__))
#endif

#endif
