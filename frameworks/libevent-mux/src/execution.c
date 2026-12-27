#if defined(USE_SEASTAR)
#include "backend.h"
#include "stack_exec_backend.h"
#include "stack_exec_seastar.h"
#include <errno.h>
#include <string.h>
int stack_exec_backend_init(const char *program, int argc, char **argv)
{
    (void)program;
    if (argc < 0 || (argc && !argv)) return -EINVAL;
    /* POSIX also supports per-core namespaces; it is not this native backend. */
    int selections = 0;
    for (int i = 0; i < argc; ++i) {
        if (!argv[i] || !strcmp(argv[i], "--")) return -EINVAL;
        const char *value = NULL;
        if (!strcmp(argv[i], "--network-stack")) {
            if (++i == argc || !argv[i]) return -EINVAL;
            value = argv[i];
        } else if (!strncmp(argv[i], "--network-stack=", 16)) {
            value = argv[i] + 16;
        }
        if (value && (strcmp(value, "native") || ++selections != 1)) return -EPROTONOSUPPORT;
    }
    return selections == 1 ? 0 : -EPROTONOSUPPORT;
}
int stack_exec_backend_thread_init(const struct stack_worker_config *config)
{
    if (!config) return -EINVAL;
    if (!stack_exec_seastar_current_worker()) return -EPERM;
    return lem_seastar_thread_init();
}
int stack_exec_backend_thread_fini(void) { return lem_seastar_thread_fini(); }
int stack_exec_backend_errno(void) { return lem_errno(); }
int stack_exec_backend_listen(int fd, int eventfd, const struct stack_worker_config *config)
{
    (void)config;
    if (eventfd != -1) return -EINVAL;
    return lem_listen_postprocess(fd);
}
#else
#define _GNU_SOURCE
#include "native.h"
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#if defined(USE_TAS)
#include <rte_eal.h>
#endif

#if defined(USE_VPP)
#include <stdatomic.h>
static pthread_t vpp_controller;
static int vpp_initialized;
static atomic_uint vpp_workers;
static _Thread_local int vpp_registered;
static pthread_key_t vpp_cleanup_key;
static void vpp_cleanup(void *unused)
{
    (void)unused;
    stack_exec_backend_thread_fini();
}
static void vpp_destroy(void)
{
    /* No global executor fini hook: process exit must follow worker joins and
     * run on the app_create owner. Never detach a live worker from another CPU. */
    if (vpp_initialized && pthread_equal(vpp_controller, pthread_self()) &&
        !atomic_load(&vpp_workers)) {
        vppcom_app_destroy();
        vpp_initialized = 0;
    }
}
#endif

#if defined(USE_MTCP)
_Thread_local mctx_t lem_mctx;
_Thread_local int lem_network_epoll = -1;
#endif
#if defined(USE_IX) || defined(USE_MTCP)
struct context_claim { struct context_claim *next; unsigned index; };
static struct context_claim *claims;
static pthread_mutex_t claims_lock = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local struct context_claim *current_claim;
static pthread_key_t cleanup_key;
static pthread_once_t cleanup_once = PTHREAD_ONCE_INIT;
static int cleanup_error;
static void cleanup(void *unused)
{
    (void)unused;
    if (stack_exec_backend_thread_fini()) perror("libevent-mux context shutdown");
}
static void make_cleanup_key(void) { cleanup_error = pthread_key_create(&cleanup_key, cleanup); }
int lem_context_index(void) { return current_claim ? (int)current_claim->index : -1; }
static int claim(unsigned index)
{
    pthread_once(&cleanup_once, make_cleanup_key);
    if (cleanup_error) { errno = cleanup_error; return -1; }
    struct context_claim *c = malloc(sizeof(*c));
    if (!c) return -1;
    int error = pthread_setspecific(cleanup_key, c);
    if (error) { free(c); errno = error; return -1; }
    pthread_mutex_lock(&claims_lock);
    for (struct context_claim *p = claims; p; p = p->next) {
        if (p->index == index) {
            pthread_mutex_unlock(&claims_lock);
            pthread_setspecific(cleanup_key, NULL);
            free(c);
            errno = EBUSY;
            return -1;
        }
    }
    c->index = index;
    c->next = claims;
    claims = current_claim = c;
    pthread_mutex_unlock(&claims_lock);
    return 0;
}
#endif

int stack_exec_backend_errno(void) { return lem_errno(); }
int stack_exec_backend_init(const char *program, int argc, char **argv)
{
#if defined(USE_IX) || defined(USE_MTCP)
    /* Native argument parsers retain argv. Preserve the program + post-- args. */
    static char **native_argv;
    if (native_argv) { errno = EALREADY; return -1; }
    if (argc < 0 || argc == INT_MAX || (argc && !argv)) { errno = EINVAL; return -1; }
    native_argv = calloc((size_t)argc + 2, sizeof(*native_argv));
    if (!native_argv) return -1;
    native_argv[0] = (char *)program;
    for (int i = 0; i < argc; ++i) native_argv[i + 1] = argv[i];
#if defined(USE_IX)
    return ix_init_global(argc + 1, native_argv);
#else
    cpu_set_t cpus;
    struct sigaction saved_sigint;
    int has_sigint;
    int rc;
    CPU_ZERO(&cpus);
    CPU_SET(0, &cpus);
    if (sched_setaffinity(0, sizeof(cpus), &cpus)) return -1;
    has_sigint = sigaction(SIGINT, NULL, &saved_sigint) == 0;
    rc = mtcp_init_main(argc + 1, native_argv);
    if (rc == 0 && has_sigint)
        sigaction(SIGINT, &saved_sigint, NULL);
    return rc;
#endif
#elif defined(USE_VPP)
    (void)argv;
    if (!program || argc) { errno = EINVAL; return -1; }
    if (vpp_initialized) { errno = EALREADY; return -1; }
    int error = pthread_key_create(&vpp_cleanup_key, vpp_cleanup);
    if (error) { errno = error; return -1; }
    int rc = vppcom_app_create(program);
    if (rc < 0) { pthread_key_delete(vpp_cleanup_key); return lem_vpp_result(rc); }
    vpp_controller = pthread_self();
    vpp_initialized = 1;
    /* With eventfd enabled, even timeout zero enters Linux epoll_wait. */
    if (vppcom_worker_mqs_epfd() >= 0) {
        vpp_destroy();
        pthread_key_delete(vpp_cleanup_key);
        errno = EOPNOTSUPP;
        return -1;
    }
    if (atexit(vpp_destroy)) {
        vpp_destroy();
        pthread_key_delete(vpp_cleanup_key);
        errno = ENOMEM;
        return -1;
    }
    return 0;
#elif defined(USE_TAS)
    (void)program; (void)argc; (void)argv;
    int rc = tas_init();
    if (rc) return rc;
    cpu_set_t cpus;
    if (sched_getaffinity(0, sizeof(cpus), &cpus)) return -1;
    CPU_CLR(0, &cpus);
    /* Keep the native secondary EAL initialization, including CPUs above 63. */
    char mask[CPU_SETSIZE / 4 + 1];
    for (int i = 0; i < CPU_SETSIZE / 4; ++i) {
        unsigned nibble = 0;
        for (int bit = 0; bit < 4; ++bit)
            if (CPU_ISSET(i * 4 + bit, &cpus)) nibble |= 1u << bit;
        mask[CPU_SETSIZE / 4 - 1 - i] = "0123456789abcdef"[nibble];
    }
    mask[CPU_SETSIZE / 4] = 0;
    char *args[] = { "tas", "--no-pci", "--proc-type", "secondary", "-c", mask, NULL };
    rc = rte_eal_init(6, args);
    return rc < 0 ? -1 : 0;
#else
    (void)program; (void)argc; (void)argv;
    return 0;
#endif
}
int stack_exec_backend_thread_init(const struct stack_worker_config *config)
{
    if (!config || config->index > INT_MAX || config->batch_depth > INT_MAX) {
        errno = EINVAL;
        return -1;
    }
#if defined(USE_IX) || defined(USE_MTCP)
    if (current_claim) {
        if (current_claim->index == config->index) return 0;
        errno = EBUSY;
        return -1;
    }
#if defined(USE_MTCP)
    struct mtcp_conf conf;
    if (mtcp_getconf(&conf)) return -1;
    if (config->index >= (unsigned)conf.num_cores) { errno = EINVAL; return -1; }
#endif
    if (claim(config->index)) return -1;
    int error = 0;
#if defined(USE_IX)
    int rc = ix_init_thread(config->batch_depth ? config->batch_depth : 1024, config->index);
    if (rc) error = rc < 0 ? -rc : rc;
    if (!error) {
        int cpu = ix_get_coreid();
        if (cpu < 0 || cpu >= CPU_SETSIZE) error = EINVAL;
        else {
            cpu_set_t cpus;
            CPU_ZERO(&cpus);
            CPU_SET(cpu, &cpus);
            if (sched_setaffinity(0, sizeof(cpus), &cpus)) error = errno;
        }
    }
#else
    lem_mctx = mtcp_create_context(config->index);
    if (!lem_mctx || mtcp_core_affinitize(config->index)) error = lem_errno() ? lem_errno() : EIO;
#endif
    if (error) {
        stack_exec_backend_thread_fini();
        errno = error;
        return -1;
    }
#elif defined(USE_VPP)
    if (!vpp_initialized) { errno = EPERM; return -1; }
    if (vppcom_worker_index() >= 0) return 0; /* app_create owns worker 0 */
    int rc = vppcom_worker_register();
    if (rc < 0) {
        /* Registration can fail after allocating the native worker. */
        if (vppcom_worker_index() >= 0) vppcom_worker_unregister();
        return lem_vpp_result(rc);
    }
    /* libevent's evutil_socket_t is signed int; do not alias sign-bit handles. */
    if (vppcom_worker_index() > 127) {
        vppcom_worker_unregister();
        errno = EOVERFLOW;
        return -1;
    }
    vpp_registered = 1;
    atomic_fetch_add(&vpp_workers, 1);
    int error = pthread_setspecific(vpp_cleanup_key, (void *)1);
    if (error) {
        stack_exec_backend_thread_fini();
        errno = error;
        return -1;
    }
#endif
    return 0;
}
int stack_exec_backend_thread_fini(void)
{
    int rc = 0;
#if defined(USE_IX) || defined(USE_MTCP)
    if (!current_claim) return 0;
    int saved = errno;
#if defined(USE_IX)
    ix_fini(); /* Final loop + flush submits the last callbacks' commands. */
#else
    if (lem_mctx) {
        rc = mtcp_destroy_context_wait(lem_mctx, 5000);
        if (rc) saved = lem_errno();
        lem_mctx = NULL;
        lem_network_epoll = -1;
    }
#endif
    /* Claims deliberately stay reserved for the lifetime of the process. */
    current_claim = NULL;
    pthread_setspecific(cleanup_key, NULL);
    errno = saved;
#elif defined(USE_VPP)
    if (vpp_registered) {
        if (vppcom_worker_index() >= 0) vppcom_worker_unregister();
        vpp_registered = 0;
        pthread_setspecific(vpp_cleanup_key, NULL);
        atomic_fetch_sub(&vpp_workers, 1);
    }
#elif defined(USE_TAS)
    /* ponytail: one final poll; backpressured teardown needs a native drain. */
    tas_sync();
#endif
    return rc;
}
int stack_exec_backend_listen(int listenfd, int eventfd,
                              const struct stack_worker_config *config)
{
    (void)listenfd; (void)eventfd; (void)config;
    /* IX/mTCP/TAS install listeners in listen(), not in the event queue. */
    return 0;
}

#endif
