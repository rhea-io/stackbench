/* Caladan defines _GNU_SOURCE on the command line. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "tfs_owner.h"
#include "controller.h"
#include <socket_mux.h>
#include <socket_mux_worker.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

/* The process stops on SIGTERM or SIGINT, the application's main or not: TF
 * Serving's never returns (main.cc's WaitForTermination waits for a gRPC
 * server nothing shuts down), so the controller does not run it. It runs
 * entry on a thread of its own and stays to serve tfs_controller_call (net
 * create and destroy) until entry returns or a stop signal arrives. On a
 * signal it ends the owners, each on its own thread after its last socket
 * call (tfs_owner_halt), then the backend (mux_fini), and the process exits
 * without returning to the application: 0, or 1 if either failed.
 *
 * Every thread blocks both signals (tfs_backend_run blocks them before the
 * backend starts any, and threads inherit the mask) except the controller,
 * only while it waits in ppoll, so the handler, which only records the
 * signal and wakes the controller, interrupts no owner or application
 * thread. A thread that unblocks them itself runs the same handler. */

static cpu_set_t application_cpus;
static int (*application_entry)(int, char **);

static int events = -1;           /* eventfd: wakes the controller */
static pthread_t controller;
static _Atomic int serving, stop_signal, stopped;
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "the signal handler needs lock-free atomics");

/* One call at a time: posted under call_lock, answered under mail_lock. */
static pthread_mutex_t call_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t mail_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t mail_done = PTHREAD_COND_INITIALIZER;
static struct { int (*fn)(void *); void *arg; int result, posted, answered; } mail;

struct application { int argc; char **argv; int status; _Atomic int done; };

/* Async-signal-safe. */
static void wake(void)
{
    uint64_t one = 1;
    (void)!write(events, &one, sizeof(one));
}
static void on_stop(int sig)
{
    int saved = errno;
    atomic_store(&stop_signal, sig);
    wake();
    errno = saved;
}
static const char *signal_name(int sig) { return sig == SIGINT ? "SIGINT" : "SIGTERM"; }

int tfs_controller_call(int (*fn)(void *), void *arg)
{
    if (!atomic_load(&serving) || pthread_equal(pthread_self(), controller)) return fn(arg);
    pthread_mutex_lock(&call_lock);
    pthread_mutex_lock(&mail_lock);
    mail.fn = fn;
    mail.arg = arg;
    mail.answered = 0;
    mail.posted = 1;
    wake();
    while (!mail.answered) pthread_cond_wait(&mail_done, &mail_lock);
    int rc = mail.result;
    pthread_mutex_unlock(&mail_lock);
    pthread_mutex_unlock(&call_lock);
    return rc;
}
static void answer(void)
{
    pthread_mutex_lock(&mail_lock);
    int posted = mail.posted;
    mail.posted = 0;
    pthread_mutex_unlock(&mail_lock);
    if (!posted) return;
    int rc = mail.fn(mail.arg);
    pthread_mutex_lock(&mail_lock);
    mail.result = rc;
    mail.answered = 1;
    pthread_cond_signal(&mail_done);
    pthread_mutex_unlock(&mail_lock);
}

/* Ends the backend once its owners are joined. The DPDK executor (iip,
 * F-Stack, Demikernel) ends it itself after the controller returns; Caladan's
 * runtime has no teardown (its mux_fini always fails with ENOTSUP). */
static int end_backend(void)
{
#if defined(USE_IIP) || defined(USE_FSTACK) || defined(USE_DEMIKERNEL) || defined(USE_CALADAN)
    return 0;
#else
    if (!mux_fini()) return 0;
    int e = mux_errno();
    e = e > 0 ? e : EIO;
    fprintf(stderr, "tfs-owner: mux_fini on %s: %s\n", tfs_backend_name(), strerror(e));
    return -e;
#endif
}

static void *run_application(void *arg)
{
    struct application *app = arg;
    app->status = application_entry(app->argc, app->argv);
    atomic_store(&app->done, 1);
    wake();
    return NULL;
}

static int stop(int sig)
{
    fprintf(stderr, "tfs-owner: %s: ending the owners and the backend\n", signal_name(sig));
    int rc = tfs_owner_halt();
    if (rc) fprintf(stderr, "tfs-owner: %s: ending the owners: %s\n", signal_name(sig), strerror(-rc));
    int fini = end_backend();
    if (!rc) rc = fini;
    if (!rc) fprintf(stderr, "tfs-owner: %s: owners and backend ended\n", signal_name(sig));
    atomic_store(&stopped, 1);
    return rc;
}

static int enter_application(int argc, char **argv)
{
    /* Backend bootstrap may pin its controller; the application's threads
     * inherit the caller's full CPU budget, not that temporary affinity. */
    if (sched_setaffinity(0, sizeof(application_cpus), &application_cpus))
        return -errno;
    controller = pthread_self();
    events = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (events < 0) return -errno;
    /* Installed after the backend started: a handler of its own would not
     * end the owners. */
    struct sigaction action = { .sa_handler = on_stop, .sa_flags = SA_RESTART };
    sigfillset(&action.sa_mask);
    if (sigaction(SIGTERM, &action, NULL) || sigaction(SIGINT, &action, NULL)) return -errno;
    sigset_t waiting;
    pthread_sigmask(SIG_BLOCK, NULL, &waiting);
    sigdelset(&waiting, SIGTERM);
    sigdelset(&waiting, SIGINT);

    struct application app = { .argc = argc, .argv = argv };
    pthread_t thread;
    atomic_store(&serving, 1);
    int rc = pthread_create(&thread, NULL, run_application, &app);
    if (rc) {
        atomic_store(&serving, 0);
        return -rc;
    }
    struct pollfd wakeup = { .fd = events, .events = POLLIN };
    for (;;) {
        answer();
        if (atomic_load(&app.done)) break;
        int sig = atomic_load(&stop_signal);
        /* No further call is answered: the application's threads that make
         * one wait until the process exits. */
        if (sig) return stop(sig);
        if (ppoll(&wakeup, 1, NULL, &waiting) < 0 && errno != EINTR) {
            /* The owners could no longer be ended: no silent carrying on. */
            fprintf(stderr, "tfs-owner: controller: ppoll: %s\n", strerror(errno));
            abort();
        }
        uint64_t count;
        (void)!read(events, &count, sizeof(count));
    }
    pthread_join(thread, NULL);
    atomic_store(&serving, 0);
    rc = end_backend();
    return app.status ? app.status : rc;
}

int tfs_backend_run(int argc, char **argv, int (*entry)(int, char **))
{
    if (!entry)
        return -EINVAL;
    if (sched_getaffinity(0, sizeof(application_cpus), &application_cpus))
        return -errno;
    sigset_t stop_signals;
    sigemptyset(&stop_signals);
    sigaddset(&stop_signals, SIGTERM);
    sigaddset(&stop_signals, SIGINT);
    int rc = pthread_sigmask(SIG_BLOCK, &stop_signals, NULL);
    if (rc) return -rc;
    application_entry = entry;
    rc = stack_controller_run(argc, argv, enter_application);
    if (atomic_load(&stopped)) {
        /* The application still runs: no return into its main, no exit
         * handlers or static destructors under its threads. */
        fflush(stdout);
        _exit(rc ? 1 : 0);
    }
    return rc;
}

const char *tfs_backend_name(void)
{
#if defined(USE_LINUX)
    return "linux";
#elif defined(USE_IX)
    return "ix";
#elif defined(USE_MTCP)
    return "mtcp";
#elif defined(USE_TAS)
    return "tas";
#elif defined(USE_CALADAN)
    return "caladan";
#elif defined(USE_SEASTAR)
    return "seastar";
#elif defined(USE_VPP)
    return "vpp";
#elif defined(USE_IIP)
    return "iip";
#elif defined(USE_FSTACK)
    return "fstack";
#elif defined(USE_DEMIKERNEL)
    return "demikernel";
#elif defined(USE_GVISOR)
    return "gvisor";
#elif defined(USE_NTCP)
    return "ntcp";
#else
#error Unsupported socket-mux backend
#endif
}
